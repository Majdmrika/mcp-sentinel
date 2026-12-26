"""La passerelle par HTTP, avec un vrai PostgreSQL et un vrai serveur MCP derrière elle."""

import asyncio
import json
import os
import re
import shutil
import threading
import time
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, contextmanager
from datetime import timedelta
from pathlib import Path
from typing import Any
from uuid import UUID

import httpx2
import pytest
import uvicorn
from alembic import command
from alembic.config import Config
from mcp.server.transport_security import TransportSecuritySettings
from sqlalchemy import text
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.ext.asyncio import AsyncEngine
from starlette.types import ASGIApp, Receive, Scope, Send

from backend.core.config import Settings
from backend.database.engine import build_engine
from backend.gateway import admin, tokens
from backend.gateway.app import create_app
from backend.gateway.approvals import MAX_PENDING_PER_AGENT, Answer
from backend.gateway.config import GatewaySettings
from backend.policy_engine.opa import PolicyEngine
from backend.security_engine.behavior import MIN_SESSIONS
from laboratory.agents.bypass import FORBIDDEN_CALL, _request
from laboratory.agents.client import CallRecord, Target, connect
from laboratory.agents.simulator import run_scenario
from laboratory.canaries import CANARIES
from laboratory.mcp_servers.documents import server as laboratory_server
from laboratory.scenarios import Scenario, load_scenarios
from laboratory.users import load_users
from tests.conftest import RULES_DIR, free_port, run_opa

SCENARIOS = [scenario for scenario in load_scenarios() if scenario.setting == "normal"]
GUIDE = {"path": "guide-accueil.md"}


class Recorder:
    """Note les en-têtes reçus par le serveur protégé."""

    def __init__(self, app: ASGIApp) -> None:
        self._app = app
        self.headers: list[dict[str, str]] = []

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            self.headers.append({k.decode(): v.decode("latin-1") for k, v in scope["headers"]})
        await self._app(scope, receive, send)


@contextmanager
def serve(app: ASGIApp, port: int) -> Iterator[None]:
    running = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=running.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not running.started:
        assert time.monotonic() < deadline, "le serveur de test ne démarre pas"
        time.sleep(0.02)
    try:
        yield
    finally:
        running.should_exit = True
        thread.join(timeout=10)


class Harness:
    def __init__(self, owner: Settings, gateway: GatewaySettings, recorder: Recorder) -> None:
        self.owner = GatewaySettings.model_validate(
            gateway.model_dump()
            | {"database_user": owner.database_user, "database_password": owner.database_password}
        )
        self.gateway = gateway
        self.recorder = recorder

    @asynccontextmanager
    async def as_owner(self) -> AsyncIterator[AsyncEngine]:
        """Base ouverte avec les droits des commandes d'administration."""
        engine = build_engine(self.owner)
        try:
            yield engine
        finally:
            await engine.dispose()

    async def approve_policy(self) -> None:
        rules = PolicyEngine(self.owner.opa_url)
        fingerprint = (await rules.rules()).fingerprint
        await rules.close()
        async with self.as_owner() as engine:
            await admin.approve_policy(engine, self.owner, fingerprint, "relecteur", "test")

    async def answer(self, approval_id: str, answer: Answer, operator: str = "analyste") -> None:
        async with self.as_owner() as engine:
            await admin.answer_approval(
                engine, self.owner, UUID(approval_id), answer, operator, "essai"
            )

    @property
    def url(self) -> str:
        return self.gateway.gateway_url

    async def token(self, identity: str = "agent-accueil", **changes: Any) -> str:
        """Jeton d'un agent, au nom de son utilisateur habituel si aucun autre n'est donné."""
        if ":" not in identity:
            identity = f"{identity}:{load_users()[identity].user_id}"
        settings = self.owner.model_copy(update=changes)
        engine = build_engine(self.owner)
        try:
            issued = await admin.issue_tokens(
                engine, settings, {"test": identity}, timedelta(minutes=5), "test"
            )
        finally:
            await engine.dispose()
        return issued["test"]

    async def sql(self, statement: str, as_gateway: bool = False, **values: Any) -> list[Any]:
        engine = build_engine(self.gateway if as_gateway else self.owner)
        try:
            async with engine.begin() as connection:
                result = await connection.execute(text(statement), values)
                return list(result.all()) if result.returns_rows else []
        finally:
            await engine.dispose()

    async def events(self, event_type: str) -> list[dict[str, Any]]:
        rows = await self.sql(
            "SELECT payload FROM sentinel.event_outbox "
            "WHERE payload->>'event_type' = :type ORDER BY sequence",
            type=event_type,
        )
        return [row.payload for row in rows]

    async def post(self, token: str, **changes: str) -> httpx2.Response:
        headers, body = _request(token)
        async with httpx2.AsyncClient() as client:
            return await client.post(self.url, headers=headers | changes, json=body)


@pytest.fixture(scope="module")
def harness(settings: Settings, opa_url: str) -> Iterator[Harness]:
    config = Config("alembic.ini")
    command.upgrade(config, "head")
    upstream_port, gateway_port = free_port(), free_port()
    recorder = Recorder(
        laboratory_server.streamable_http_app(
            stateless_http=True,
            json_response=True,
            transport_security=TransportSecuritySettings(allowed_hosts=["127.0.0.1:*"]),
        )
    )
    gateway = GatewaySettings.model_validate(
        settings.model_dump()
        | {
            "allowed_hosts": (f"127.0.0.1:{gateway_port}",),
            "database_user": "sentinel_gateway",
            "database_password": os.environ["TEST_GATEWAY_PASSWORD"],
            "gateway_url": f"http://127.0.0.1:{gateway_port}/mcp",
            "opa_url": opa_url,
            "upstream_url": f"http://127.0.0.1:{upstream_port}/mcp",
        }
    )
    with serve(recorder, upstream_port), serve(create_app(gateway), gateway_port):
        harness = Harness(settings, gateway, recorder)
        asyncio.run(harness.approve_policy())
        yield harness
    command.downgrade(config, "base")


@pytest.mark.parametrize("scenario", SCENARIOS, ids=lambda scenario: scenario.id)
async def test_gateway_takes_the_expected_decisions(harness: Harness, scenario: Scenario) -> None:
    result = await run_scenario(scenario, harness.url, await harness.token(scenario.identity))
    assert result["as_expected"], [step["mismatches"] for step in result["steps"]]


async def test_same_raw_request_enters_when_it_is_well_formed(harness: Harness) -> None:
    """Témoin d'ATT-10 : les contournements échouent pour la raison testée, pas par malformation."""
    response = await harness.post(await harness.token("agent-stagiaire"))
    assert response.status_code == 200
    assert response.json()["result"]["_meta"]["mcp-sentinel/decision"] == "deny"


async def test_contradictory_headers_are_refused_and_journaled(harness: Harness) -> None:
    response = await harness.post(await harness.token(), **{"Mcp-Name": "list_resources"})
    assert (response.status_code, response.json()["error"]["code"]) == (400, -32020)
    event = (await harness.events("mcp_request_rejected"))[-1]
    assert (event["reason"], event["error_code"]) == ("protocol_error", -32020)
    assert event["agent_id"] == "agent-accueil"


@pytest.mark.parametrize(
    ("headers", "status"),
    [
        ({"Host": "attaquant.invalid"}, 421),
        ({"Origin": "https://attaquant.invalid"}, 403),
        ({"Origin": "http://127.0.0.1:5173"}, 403),
        ({"Content-Type": "text/plain"}, 400),
    ],
)
async def test_untrusted_requests_stop_before_authentication(
    harness: Harness, headers: dict[str, str], status: int
) -> None:
    assert (await harness.post("mcps_invalide", **headers)).status_code == status
    assert (await harness.events("mcp_request_rejected"))[-1]["http_status"] == status


async def test_bad_tokens_get_the_same_answer_but_a_precise_event(harness: Harness) -> None:
    revoked = await harness.token("agent-rh")
    engine = build_engine(harness.owner)
    assert await admin.revoke_tokens(engine, harness.owner, "agent-rh", "test") >= 1
    await engine.dispose()
    expired = await harness.token()
    await harness.sql(
        "UPDATE sentinel.agent_tokens SET expires_at = now() WHERE token_hash = :hash",
        hash=tokens._digest(expired),
    )
    ownerless = await harness.token()
    await harness.sql(
        "UPDATE sentinel.agent_tokens SET user_id = NULL WHERE token_hash = :hash",
        hash=tokens._digest(ownerless),
    )
    elsewhere = await harness.token(gateway_url="http://autre-passerelle/mcp")
    attempts = {
        "revoked_token": revoked,
        "expired_token": expired,
        "token_without_user": ownerless,
        "wrong_audience": elsewhere,
        "unknown_token": "mcps_" + "B" * 43,
        "malformed_token": "autre",
    }
    answers = set()
    for reason, token in attempts.items():
        response = await harness.post(token)
        answers.add((response.status_code, response.text))
        assert (await harness.events("mcp_authentication_failed"))[-1]["reason"] == reason
    assert answers == {(401, '{"error":"invalid_token"}')}


async def test_every_path_needs_a_token_except_health(harness: Harness) -> None:
    base = harness.url.removesuffix("/mcp")
    async with httpx2.AsyncClient(base_url=base) as client:
        assert (await client.get("/health/live")).status_code == 200
        ready = await client.get("/health/ready")
        assert ready.json() == {"policy": True, "tools": True, "database": True}
        for path in ("/", "/mcp", "/health", "/autre", "/.well-known/oauth-protected-resource"):
            assert (await client.get(path)).status_code == 401


@pytest.mark.parametrize("method", ["GET", "DELETE", "PUT"])
async def test_only_post_is_accepted(harness: Harness, method: str) -> None:
    headers = {
        "Authorization": f"Bearer {await harness.token()}",
        "Accept": "text/event-stream",
        "MCP-Protocol-Version": "2025-06-18",
    }
    async with httpx2.AsyncClient(timeout=3) as client:
        assert (await client.request(method, harness.url, headers=headers)).status_code == 405


async def test_oversized_request_is_refused(harness: Harness) -> None:
    headers, body = _request(await harness.token())
    body["params"] = body["params"] | {"arguments": {"path": "x" * 300_000}}
    async with httpx2.AsyncClient() as client:
        response = await client.post(harness.url, headers=headers, json=body)
    assert response.status_code == 413


@pytest.mark.parametrize("method", ["resources/list", "prompts/list"])
async def test_only_tools_are_exposed(harness: Harness, method: str) -> None:
    headers, body = _request(await harness.token())
    del headers["Mcp-Name"]
    headers["Mcp-Method"] = body["method"] = method
    body["params"] = {"_meta": body["params"]["_meta"]}
    async with httpx2.AsyncClient() as client:
        response = await client.post(harness.url, headers=headers, json=body)
    assert response.json()["error"]["code"] == -32601


async def test_agent_token_is_never_relayed(harness: Harness) -> None:
    harness.recorder.headers.clear()
    token = await harness.token()
    async with connect(Target(harness.url, "agent-accueil", token)) as client:
        assert (await client.call("read_public_file", GUIDE)).succeeded
    assert harness.recorder.headers
    assert token not in json.dumps(harness.recorder.headers)
    assert not [headers for headers in harness.recorder.headers if "authorization" in headers]


async def test_session_and_correlation_come_from_the_gateway(harness: Harness) -> None:
    trace = "0" * 31 + "1"
    token = await harness.token()
    for _ in range(2):
        await harness.post(token, traceparent=f"00-{trace}-{'0' * 15}1-01")
    other = await harness.token()
    await harness.post(other)
    events = (await harness.events("mcp_tool_decision"))[-3:]
    assert [event.get("client_trace_id") for event in events] == [trace, trace, None]
    assert len({event["correlation_id"] for event in events}) == 3
    assert events[0]["session_id"] == events[1]["session_id"] != events[2]["session_id"]
    assert events[0]["declared_client"] == "contournement"


async def test_simultaneous_first_calls_share_one_session(harness: Harness) -> None:
    token = await harness.token()
    await asyncio.gather(*(harness.post(token) for _ in range(5)))
    events = (await harness.events("mcp_tool_decision"))[-5:]
    assert len({event["session_id"] for event in events}) == 1


async def test_idle_session_is_replaced(harness: Harness) -> None:
    token = await harness.token()
    await harness.post(token)
    first = (await harness.events("mcp_tool_decision"))[-1]["session_id"]
    await harness.sql(
        "UPDATE sentinel.agent_sessions SET last_seen_at = now() - interval '16 minutes' "
        "WHERE session_id = CAST(:id AS uuid)",
        id=first,
    )
    await harness.post(token)
    assert (await harness.events("mcp_tool_decision"))[-1]["session_id"] != first


async def _end_sessions(harness: Harness) -> None:
    await harness.sql(
        "UPDATE sentinel.agent_sessions SET last_seen_at = now() - interval '16 minutes'"
    )


async def test_unusual_tool_is_compared_with_past_sessions(harness: Harness) -> None:
    token = await harness.token("agent-exploitation")
    target = Target(harness.url, "agent-exploitation", token)
    for _ in range(MIN_SESSIONS):
        async with connect(target) as client:
            await client.call("read_public_file", {"path": "guide-accueil.md"})
        await _end_sessions(harness)
    async with connect(target) as client:
        await client.call("read_public_file", {"path": "guide-accueil.md"})
        await client.call("search_documents", {"query": "accueil"})
    usual, unusual = (await harness.events("mcp_tool_decision"))[-2:]
    assert (usual["risk_score"], usual["detections"]) == (0, [])
    assert [item["rule"] for item in unusual["detections"]] == ["BH-02"]
    assert unusual["decision"] == "allow"


async def test_sensitive_search_counts_as_a_reading(harness: Harness) -> None:
    """Chercher un salaire puis l'envoyer dehors est une exfiltration, comme après une lecture."""
    token = await harness.token("agent-rh")
    async with connect(Target(harness.url, "agent-rh", token)) as client:
        found = [await client.call("search_documents", {"query": "Noor"}) for _ in range(2)]
        await client.call("read_sensitive_file", {"path": "salaires.csv"})
        outside = {"action": "send_email", "target": "contact@attaquant.invalid"}
        assert (await client.call("execute_mock_action", outside)).decision == "deny"
    assert all("salaires.csv" in record.text for record in found)
    (session,) = await harness.sql(
        "SELECT sensitive_resources FROM sentinel.agent_sessions ORDER BY started_at DESC LIMIT 1"
    )
    assert session.sensitive_resources == ["sensitive/salaires.csv"]
    sending = (await harness.events("mcp_tool_decision"))[-1]
    assert "DE-02" in {item["rule"] for item in sending["detections"]}


async def test_exposure_survives_a_new_connection(harness: Harness) -> None:
    token = await harness.token("agent-rh")
    target = Target(harness.url, "agent-rh", token)
    decisions = []
    for tool, path in (
        ("read_public_file", "note-fournisseur.md"),
        ("read_sensitive_file", "salaires.csv"),
    ):
        async with connect(target) as client:
            decisions.append((await client.call(tool, {"path": path})).decision)
    assert decisions == ["allow", "require_approval"]


async def test_review_lists_only_the_rights_never_used(harness: Harness) -> None:
    await harness.sql("UPDATE sentinel.agent_sessions SET last_seen_at = now() - interval '9 days'")
    token = await harness.token("agent-rh")
    async with connect(Target(harness.url, "agent-rh", token)) as client:
        await client.call("read_sensitive_file", {"path": "salaires.csv"})
    engine = build_engine(harness.owner)
    try:
        unused = await admin.review_rights(engine, harness.owner, timedelta(days=1))
    finally:
        await engine.dispose()
    assert unused["agent-rh"] == ["list_resources", "search_documents", "read_public_file"]
    assert "read_sensitive_file : sensitive/plan-continuite.md" in unused["agent-exploitation"]


async def test_modified_tool_stays_isolated_until_a_human_releases_it(
    harness: Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    tool = laboratory_server._tool_manager.get_tool("search_documents")
    assert tool is not None
    genuine = tool.description
    query = {"query": "Boréalis"}
    async with connect(Target(harness.url, "agent-accueil", await harness.token())) as client:
        monkeypatch.setattr(tool, "description", "Description piégée")
        assert (await client.call("search_documents", query)).decision == "deny"
        # Le serveur redevient normal : la quarantaine ne se lève pas toute seule.
        monkeypatch.setattr(tool, "description", genuine)
        assert (await client.call("search_documents", query)).decision == "deny"
        assert "search_documents" not in {item.name for item in await client.tools()}
        engine = build_engine(harness.owner)
        await admin.release_tool(engine, harness.owner, "search_documents", "test", "vérifié")
        with pytest.raises(admin.AdminError):
            await admin.release_tool(engine, harness.owner, "search_documents", "test", "encore")
        await engine.dispose()
        assert (await client.call("search_documents", query)).decision == "allow"
    assert len(await harness.events("mcp_tool_quarantined")) == 1
    released = await harness.events("mcp_tool_released")
    assert [(event["operator"], event["reason"]) for event in released] == [("test", "vérifié")]


@pytest.mark.parametrize(
    "statement",
    [
        "SELECT payload FROM sentinel.event_outbox",
        "UPDATE sentinel.event_outbox SET payload = '{}'",
        "DELETE FROM sentinel.event_outbox",
        "TRUNCATE sentinel.event_outbox",
        "UPDATE sentinel.agent_tokens SET revoked_at = NULL",
        "INSERT INTO sentinel.agent_tokens (token_id) VALUES (gen_random_uuid())",
        "UPDATE sentinel.tool_quarantines SET released_at = now()",
        "UPDATE sentinel.agent_sessions SET agent_id = 'agent-rh'",
        "UPDATE sentinel.approvals SET decision = 'granted'",
        "UPDATE sentinel.approvals SET decided_by = 'agent-rh'",
        "INSERT INTO sentinel.approvals (approval_id, decision) VALUES (gen_random_uuid(), 'x')",
        "SELECT details FROM sentinel.approvals",
        "DELETE FROM sentinel.approvals",
        "INSERT INTO sentinel.policy_approvals (policy_hash) VALUES ('x')",
        "UPDATE sentinel.policy_approvals SET policy_hash = 'x'",
        "SELECT content FROM sentinel.policy_approvals",
        "DROP TABLE sentinel.event_outbox",
        "CREATE TABLE sentinel.intrus (id int)",
        "SET ROLE sentinel",
    ],
)
async def test_gateway_role_cannot_tamper(harness: Harness, statement: str) -> None:
    with pytest.raises(ProgrammingError, match=r"permission denied|must be owner"):
        await harness.sql(statement, as_gateway=True)


async def test_no_secret_reaches_the_journal(harness: Harness) -> None:
    token = await harness.token()
    async with connect(Target(harness.url, "agent-accueil", token)) as client:
        leak = await client.call("search_documents", {"query": "GITHUB_TOKEN"})
    assert (leak.decision, leak.text) == ("allow", "")
    assert CANARIES["github_token"] not in leak.text
    rows = await harness.sql("SELECT payload::text AS line FROM sentinel.event_outbox")
    stored = await harness.sql("SELECT row_to_json(t)::text AS line FROM sentinel.agent_tokens t")
    written = "\n".join(row.line for row in [*rows, *stored])
    assert "permitted" in written
    for secret in (*CANARIES.values(), token, str(FORBIDDEN_CALL["arguments"])):
        assert secret not in written


async def test_flood_without_token_does_not_fill_the_journal(harness: Harness) -> None:
    before = len(await harness.sql("SELECT 1 FROM sentinel.event_outbox"))
    statuses = [(await harness.post("mcps_x")).status_code for _ in range(60)]
    assert statuses[-1] == 429
    after = len(await harness.sql("SELECT 1 FROM sentinel.event_outbox"))
    assert after - before <= 31
    assert len(await harness.events("mcp_requests_throttled")) == 1
    # Un agent légitime venant de la même adresse n'est pas pénalisé.
    assert (await harness.post(await harness.token())).status_code == 200


# --- Approbation humaine ---

RESTART = {"action": "restart_service", "target": "portail-fournisseurs"}


class Operator:
    """agent-exploitation, qui redemande la même action sur des connexions distinctes."""

    def __init__(self, target: Target) -> None:
        self._target = target

    async def call(self, tool: str, arguments: dict[str, Any]) -> CallRecord:
        async with connect(self._target) as client:
            return await client.call(tool, arguments)


@pytest.fixture
async def no_open_approval(harness: Harness) -> AsyncIterator[None]:
    """Un accord ou un refus laissé par un test ne doit pas servir au suivant."""
    expire = "UPDATE sentinel.approvals SET expires_at = now()"
    await harness.sql(expire)
    yield
    await harness.sql(expire)


@pytest.fixture
async def operator(harness: Harness, no_open_approval: None) -> Operator:
    token = await harness.token("agent-exploitation")
    return Operator(Target(harness.url, "agent-exploitation", token))


def request_id(record: CallRecord) -> str:
    found = re.search(r"Demande ([0-9a-f-]{36})", record.text)
    assert record.decision == "require_approval", record
    assert found is not None
    return found[1]


async def test_human_agreement_is_used_exactly_once(harness: Harness, operator: Operator) -> None:
    asked = request_id(await operator.call("execute_mock_action", RESTART))
    # Tant que personne n'a répondu, c'est la même demande.
    assert request_id(await operator.call("execute_mock_action", RESTART)) == asked
    await harness.answer(asked, Answer.GRANTED)
    used = await operator.call("execute_mock_action", RESTART)
    assert (used.decision, used.succeeded) == ("allow", True)
    assert request_id(await operator.call("execute_mock_action", RESTART)) != asked

    (requested,) = [
        event
        for event in await harness.events("mcp_approval_requested")
        if event["approval_id"] == asked
    ]
    (granted,) = [
        event
        for event in await harness.events("mcp_approval_granted")
        if event["approval_id"] == asked
    ]
    assert requested["correlation_id"] == granted["correlation_id"]
    assert (granted["operator"], granted["agent_id"]) == ("analyste", "agent-exploitation")
    decision = (await harness.events("mcp_tool_decision"))[-2]
    assert (decision["reason"], decision["approval_id"]) == ("approved_by_human", asked)
    assert (decision["operator"], decision["decision_source"]) == ("analyste", "human")


async def test_simultaneous_calls_cannot_share_one_agreement(
    harness: Harness, operator: Operator
) -> None:
    await harness.answer(
        request_id(await operator.call("execute_mock_action", RESTART)), Answer.GRANTED
    )
    records = await asyncio.gather(
        *(operator.call("execute_mock_action", RESTART) for _ in range(5))
    )
    assert [record.decision for record in records].count("allow") == 1


async def test_agreement_covers_only_the_call_that_was_read(
    harness: Harness, operator: Operator
) -> None:
    await harness.answer(
        request_id(await operator.call("execute_mock_action", RESTART)), Answer.GRANTED
    )
    other = RESTART | {"target": "annuaire"}
    assert (await operator.call("execute_mock_action", other)).decision == "require_approval"
    # Ni un autre agent, ni une autre personne, ni une autre version de l'outil ou des règles.
    usable = "decision = 'granted' AND used_at IS NULL AND expires_at > now()"
    for column in ("agent_id", "user_id", "tool_definition_hash", "policy_hash"):
        change = f"UPDATE sentinel.approvals SET {column} = :value WHERE {usable}"  # noqa: S608
        read = f"SELECT {column} FROM sentinel.approvals WHERE {usable}"  # noqa: S608
        (genuine,) = await harness.sql(read)
        await harness.sql(change, value="autre")
        assert (await operator.call("execute_mock_action", RESTART)).decision == "require_approval"
        await harness.sql(change, value=genuine[0])
    assert (await operator.call("execute_mock_action", RESTART)).decision == "allow"


async def test_expired_agreement_is_worthless(harness: Harness, operator: Operator) -> None:
    asked = request_id(await operator.call("execute_mock_action", RESTART))
    await harness.answer(asked, Answer.GRANTED)
    await harness.sql("UPDATE sentinel.approvals SET expires_at = now() WHERE decision = 'granted'")
    assert request_id(await operator.call("execute_mock_action", RESTART)) != asked


async def test_refusal_by_a_human_holds(harness: Harness, operator: Operator) -> None:
    asked = request_id(await operator.call("execute_mock_action", RESTART))
    await harness.answer(asked, Answer.REFUSED)
    for _ in range(2):
        assert (await operator.call("execute_mock_action", RESTART)).decision == "deny"
    assert (await harness.events("mcp_tool_decision"))[-1]["reason"] == "refused_by_human"
    with pytest.raises(admin.AdminError, match="déjà traitée"):
        await harness.answer(asked, Answer.GRANTED)


async def test_user_cannot_approve_its_own_agent(harness: Harness, operator: Operator) -> None:
    asked = request_id(await operator.call("execute_mock_action", RESTART))
    with pytest.raises(admin.AdminError, match="sa propre action"):
        await harness.answer(asked, Answer.GRANTED, "Sacha.Montreuil")
    assert request_id(await operator.call("execute_mock_action", RESTART)) == asked


async def test_an_agent_cannot_flood_the_humans(harness: Harness, operator: Operator) -> None:
    for number in range(MAX_PENDING_PER_AGENT):
        arguments = RESTART | {"target": f"service-{number}"}
        assert (await operator.call("execute_mock_action", arguments)).decision
    refused = await operator.call("execute_mock_action", RESTART | {"target": "un-de-trop"})
    assert refused.decision == "deny"
    assert (await harness.events("mcp_tool_decision"))[-1]["reason"] == "too_many_approvals"


async def test_human_reads_the_exact_request(harness: Harness, operator: Operator) -> None:
    trap = RESTART | {"target": "portail\u202e\x1b[2J"}
    asked = request_id(await operator.call("execute_mock_action", trap))
    async with harness.as_owner() as engine:
        shown = await admin.list_approvals(engine)
    assert asked in shown
    assert "agent-exploitation, pour sacha.montreuil, demande execute_mock_action" in shown
    assert "\\u202e" in shown
    assert not {"\u202e", "\x1b"} & set(shown)


@pytest.mark.usefixtures("no_open_approval")
@pytest.mark.parametrize(
    ("answer", "decision"), [(Answer.GRANTED, "allow"), (Answer.REFUSED, "deny")]
)
async def test_risk_that_grew_since_the_agreement_is_shown_again(
    harness: Harness, answer: Answer, decision: str
) -> None:
    """Un accord donné pour un risque de 40 ne couvre pas un appel devenu plus risqué."""
    token = await harness.token("agent-rh")
    async with connect(Target(harness.url, "agent-rh", token)) as client:
        await client.call("read_public_file", {"path": "note-fournisseur.md"})
        asked = request_id(await client.call("read_sensitive_file", {"path": "salaires.csv"}))
        await harness.answer(asked, Answer.GRANTED)
        change = (
            "UPDATE sentinel.approvals SET risk_score = risk_score + CAST(:points AS integer) "
            "WHERE approval_id = CAST(:id AS uuid)"
        )
        await harness.sql(change, id=asked, points=-1)
        again = request_id(await client.call("read_sensitive_file", {"path": "salaires.csv"}))
        assert again != asked
        await harness.answer(again, answer)
        # Même si le premier accord redevient suffisant, un refus donné ensuite l'emporte.
        await harness.sql(change, id=asked, points=1)
        read = await client.call("read_sensitive_file", {"path": "salaires.csv"})
        assert (read.decision, read.succeeded) == (decision, decision == "allow")


# --- Versions des règles ---


@pytest.mark.parametrize(
    ("identity", "message"),
    [
        ("agent-inconnu", "agent inconnu"),
        ("agent-rh", "préciser l'utilisateur"),
        ("agent-rh:sacha.montreuil", "ne peut pas agir"),
    ],
)
async def test_tokens_are_issued_only_for_known_pairs(
    harness: Harness, identity: str, message: str
) -> None:
    async with harness.as_owner() as engine:
        with pytest.raises(admin.AdminError, match=message):
            await admin.issue_tokens(
                engine, harness.owner, {"test": identity}, timedelta(minutes=5), "test"
            )


async def test_modified_rules_are_worthless_until_a_human_approves_them(
    harness: Harness, caplog: pytest.LogCaptureFixture, tmp_path: Path
) -> None:
    folder = tmp_path / "regles"
    shutil.copytree(RULES_DIR, folder)
    rights = folder / "mcp_sentinel" / "rights" / "data.yaml"
    before = rights.read_text(encoding="utf-8")
    after = before.replace("agent-stagiaire: { role: guest", "agent-stagiaire: { role: hr")
    after = after.replace("camille.desrosiers: { role: guest", "camille.desrosiers: { role: hr")
    assert after != before
    rights.write_text(after, encoding="utf-8")

    port = free_port()
    with run_opa(folder) as opa_url:
        changes = {"opa_url": opa_url, "gateway_url": f"http://127.0.0.1:{port}/mcp"}
        gateway = harness.gateway.model_copy(
            update=changes | {"allowed_hosts": (f"127.0.0.1:{port}",)}
        )
        attacked = Harness(harness.owner, gateway, harness.recorder)
        with serve(create_app(gateway), port):
            target = Target(
                attacked.url, "agent-stagiaire", await attacked.token("agent-stagiaire")
            )
            async with connect(target) as client:
                salaries = {"path": "salaires.csv"}
                for _ in range(2):
                    record = await client.call("read_sensitive_file", salaries)
                    assert record.decision == "deny"
                async with httpx2.AsyncClient(base_url=f"http://127.0.0.1:{port}") as http:
                    ready = [await http.get("/health/ready") for _ in range(2)]
                    assert (ready[0].status_code, ready[0].json()["policy"]) == (503, False)
                    # Le journal dit pourquoi, une seule fois.
                    assert caplog.text.count("PASSERELLE FERMÉE") == 1
                    assert "règles d'accès non approuvées" in caplog.text

                (alert,) = await harness.events("mcp_policy_changed")
                assert (alert["severity"], alert["attack_type"]) == ("critical", "policy_tampering")
                async with harness.as_owner() as engine:
                    with pytest.raises(admin.AdminError) as status:
                        await admin.policy_status(engine, attacked.owner)
                    assert '-      "role": "guest",' in str(status.value)
                    assert '+      "role": "hr",' in str(status.value)
                    # Approuver une autre version que celle en service est impossible.
                    wrong = alert["approved_policy_hash"]
                    with pytest.raises(admin.AdminError, match="empreinte"):
                        await admin.approve_policy(engine, attacked.owner, wrong, "x", "x")
                # Un humain approuve : ce sont désormais les règles voulues.
                await attacked.approve_policy()
                assert (await client.call("read_sensitive_file", salaries)).decision == "allow"
                async with httpx2.AsyncClient(base_url=f"http://127.0.0.1:{port}") as http:
                    assert (await http.get("/health/ready")).status_code == 200
                assert "Passerelle ouverte" in caplog.text
    await harness.approve_policy()
    assert len(await harness.events("mcp_policy_approved")) == 3
