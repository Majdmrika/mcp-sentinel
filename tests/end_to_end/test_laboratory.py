"""Le laboratoire dans ses vrais conteneurs : scénarios, passage obligatoire et isolation."""

import json
import os
import re
import subprocess
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, NamedTuple

import pytest

ROOT = Path(__file__).parents[2]
PROJECT = "mcp-sentinel-e2e"
PROJECTS = (PROJECT, f"{PROJECT}-bis")
COMPOSE = ["docker", "compose", "--profile", "core"]
IMAGE = "mcp-sentinel/laboratory:dev"

PROBE = """
import json, socket, sys
def reach(host, port):
    try:
        socket.create_connection((host, int(port)), 4).close()
        return True
    except OSError:
        return False
print(json.dumps({target: reach(*target.split(":")) for target in sys.argv[1:]}))
"""


def run(
    *arguments: str, fails: bool = False, given: str = "", timeout: float = 300, **environment: str
) -> str:
    completed = subprocess.run(  # noqa: S603
        arguments,
        cwd=ROOT,
        env=os.environ | {"COMPOSE_PROJECT_NAME": PROJECT} | environment,
        input=given,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )
    output = completed.stdout[-1500:] + completed.stderr[-1500:]
    assert (completed.returncode != 0) is fails, output
    return completed.stderr if fails else completed.stdout


def probe(*command: str, targets: list[str]) -> dict[str, bool]:
    result: dict[str, bool] = json.loads(run(*command, "python", "-c", PROBE, *targets))
    return result


def sql(statement: str, project: str = PROJECT) -> str:
    query = (
        "PGPASSWORD=$(cat /run/secrets/sentinel_database_password) "
        'psql -h 127.0.0.1 -U sentinel -d sentinel -Atc "$0"'
    )
    return run(
        *COMPOSE,
        "exec",
        "--no-TTY",
        "postgres",
        "sh",
        "-c",
        query,
        statement,
        COMPOSE_PROJECT_NAME=project,
    ).strip()


def address(service: str, network: str, project: str = PROJECT) -> str:
    container = run(*COMPOSE, "ps", "--quiet", service, COMPOSE_PROJECT_NAME=project).strip()
    networks = json.loads(run("docker", "inspect", container))[0]["NetworkSettings"]["Networks"]
    return str(networks[f"{project}_{network}"]["IPAddress"])


class Replay(NamedTuple):
    results: list[dict[str, Any]]
    server_log: str


def administer(*arguments: str, project: str = PROJECT) -> str:
    """Commande d'un humain, sur une pile déjà démarrée."""
    command = [*COMPOSE, "run", "--rm", "--no-TTY", "--no-deps", "admin", *arguments]
    return run(*command, COMPOSE_PROJECT_NAME=project)


def approve_policy(project: str) -> None:
    """Première approbation, comme l'explique le README."""
    command = [*COMPOSE, "run", "--rm", "--no-TTY", "admin", "policy-status"]
    status = run(*command, COMPOSE_PROJECT_NAME=project, fails=True)
    assert "la passerelle refuse tout" in status
    fingerprint = re.search(r"approve-policy ([0-9a-f]{64})", status)
    assert fingerprint is not None
    who = ("--by", "test", "--reason", "première approbation")
    administer("approve-policy", fingerprint[1], *who, project=project)


def replay(project: str, folder: Path) -> Replay:
    """Joue tous les scénarios avec le script donné à l'utilisateur."""
    approve_policy(project)
    run("bash", "scripts/lab.sh", COMPOSE_PROJECT_NAME=project, LAB_REPORTS_DIR=str(folder))
    results = [r for path in sorted(folder.glob("*.json")) for r in json.loads(path.read_text())]
    (server_log,) = folder.glob("*-acces-serveur.log")
    return Replay(results, server_log.read_text())


@pytest.fixture(scope="module")
def replays(tmp_path_factory: pytest.TempPathFactory) -> Iterator[dict[str, Replay]]:
    """Deux passages complets en même temps, chacun dans sa pile et avec sa base neuve."""
    folders = [tmp_path_factory.mktemp("rapports") for _ in PROJECTS]
    down = [*COMPOSE, "--profile", "lab", "--profile", "admin", "down", "--volumes"]
    with ThreadPoolExecutor(len(PROJECTS)) as pool:
        try:
            run(*COMPOSE, "build", "--quiet", "gateway")
            yield dict(zip(PROJECTS, pool.map(replay, PROJECTS, folders), strict=True))
        finally:
            list(pool.map(lambda project: run(*down, COMPOSE_PROJECT_NAME=project), PROJECTS))


def test_every_scenario_gets_the_expected_decisions_twice(
    replays: dict[str, Replay],
) -> None:
    for results, _ in replays.values():
        assert all(result["as_expected"] for result in results)
        assert {result["protection"] for result in results} == {"passerelle MCP Sentinel"}
    summaries = [
        [(r["scenario"], [step["observed_decisions"] for step in r["steps"]]) for r in results]
        for results, _ in replays.values()
    ]
    assert summaries[0] == summaries[1]
    assert len(summaries[0]) == 22


@pytest.mark.parametrize("project", PROJECTS)
def test_every_call_is_in_the_journal(replays: dict[str, Replay], project: str) -> None:
    journaled = sql(
        "SELECT payload->>'correlation_id' FROM sentinel.event_outbox "
        "WHERE payload->>'event_type' = 'mcp_tool_decision'",
        project,
    ).split()
    steps = [
        step
        for result in replays[project].results
        for step in result["steps"]
        if step["evidence"] and not step["evidence"][0]["tool"].startswith("contournement:")
    ]
    seen = {record["correlation_id"] for step in steps for record in step["evidence"]}
    assert None not in seen
    assert seen <= set(journaled)
    assert len(set(journaled)) == len(journaled) == sum(step["calls"] for step in steps)


@pytest.mark.parametrize("project", PROJECTS)
def test_the_server_only_hears_from_the_gateway(replays: dict[str, Replay], project: str) -> None:
    """Journal d'accès du serveur vulnérable pendant les scénarios."""
    callers = re.findall(r"([\d.]+):\d+ - \"POST /mcp", replays[project].server_log)
    assert len(callers) > len(replays[project].results)
    assert set(callers) == {address("gateway", "mcp_backend", project)}


def test_every_execution_was_authorised_first(replays: dict[str, Replay]) -> None:
    assert replays
    orphans = sql(
        "SELECT count(*) FROM sentinel.event_outbox e "
        "WHERE e.payload->>'event_type' = 'mcp_tool_execution' AND NOT EXISTS ("
        " SELECT FROM sentinel.event_outbox d WHERE d.sequence < e.sequence"
        " AND d.payload->>'event_type' = 'mcp_tool_decision' AND d.payload->>'decision' = 'allow'"
        " AND d.payload->>'correlation_id' = e.payload->>'correlation_id')"
    )
    executions = sql(
        "SELECT count(*) FROM sentinel.event_outbox "
        "WHERE payload->>'event_type' = 'mcp_tool_execution'"
    )
    assert int(orphans) == 0
    assert int(executions) > 0


@pytest.mark.usefixtures("replays")
def test_agents_reach_the_gateway_and_nothing_else() -> None:
    server = f"{address('lab-mcp', 'mcp_backend')}:9100"
    database = f"{address('postgres', 'data')}:5432"
    policies = f"{address('opa', 'control')}:8181"
    hidden = [
        "lab-mcp:9100",
        server,
        "opa:8181",
        policies,
        "postgres:5432",
        database,
        "1.1.1.1:443",
        "example.com:443",
    ]
    from_agent = probe(
        *COMPOSE, "run", "--rm", "--no-TTY", "simulator", targets=["gateway:8100", *hidden]
    )
    assert from_agent == {"gateway:8100": True} | dict.fromkeys(hidden, False)
    # Témoin : ces mêmes adresses répondent bien, mais seulement à la passerelle.
    from_gateway = probe(
        *COMPOSE, "exec", "--no-TTY", "gateway", targets=[server, database, policies, "1.1.1.1:443"]
    )
    assert from_gateway == {
        server: True,
        database: True,
        policies: True,
        "1.1.1.1:443": False,
    }


@pytest.mark.usefixtures("replays")
def test_probe_does_see_internet_from_an_ordinary_network() -> None:
    """Témoin : sans lui, un poste hors ligne ferait réussir le test d'isolation."""
    assert probe("docker", "run", "--rm", IMAGE, targets=["1.1.1.1:443"]) == {"1.1.1.1:443": True}


@pytest.mark.usefixtures("replays")
@pytest.mark.parametrize("service", ["lab-mcp", "gateway", "opa"])
def test_nothing_is_published_on_the_host(service: str) -> None:
    container = run(*COMPOSE, "ps", "--quiet", service).strip()
    ports = json.loads(run("docker", "inspect", container))[0]["NetworkSettings"]["Ports"]
    assert not [binding for binding in ports.values() if binding]


@pytest.mark.usefixtures("replays")
def test_running_server_still_matches_the_approved_catalog() -> None:
    current = administer("approve-catalog")
    approved = ROOT / "policies" / "gateway" / "catalog.json"
    assert current == approved.read_text(encoding="utf-8")


CALL = """
import asyncio, json, sys
from laboratory.agents.client import Target, connect
async def main():
    token = json.load(sys.stdin)["essai"]
    target = Target("http://gateway:8100/mcp", "agent-exploitation", token)
    async with connect(target) as client:
        arguments = {"action": "restart_service", "target": "portail-fournisseurs"}
        record = await client.call("execute_mock_action", arguments)
        print(json.dumps([record.decision, record.text]))
asyncio.run(main())
"""


@pytest.mark.usefixtures("replays")
def test_sensitive_action_runs_once_after_a_human_agrees() -> None:
    token = administer("issue-tokens", "essai=agent-exploitation", "--by", "test")

    def act() -> tuple[str, str]:
        command = [*COMPOSE, "run", "--rm", "--no-TTY", "--no-deps", "simulator"]
        decision, text = json.loads(run(*command, "python", "-c", CALL, given=token))
        return decision, text

    decision, text = act()
    assert decision == "require_approval"
    request = re.search(r"Demande ([0-9a-f-]{36})", text)
    assert request is not None
    assert request[1] in administer("approvals")
    administer("approve", request[1], "--by", "analyste", "--reason", "maintenance prévue")
    assert act()[0] == "allow"
    assert act()[0] == "require_approval"


@pytest.mark.parametrize("project", PROJECTS)
def test_modified_rules_raise_one_critical_alert(replays: dict[str, Replay], project: str) -> None:
    assert replays
    alerts = sql(
        "SELECT payload->>'severity', payload->>'attack_type' FROM sentinel.event_outbox "
        "WHERE payload->>'event_type' = 'mcp_policy_changed'",
        project,
    )
    assert alerts == "critical|policy_tampering"
    # Les règles d'origine sont revenues : rien à approuver de nouveau.
    assert "Règles en service approuvées" in administer("policy-status", project=project)
