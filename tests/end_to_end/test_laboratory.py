"""Le laboratoire dans ses vrais conteneurs : scénarios et isolation réseau."""

import json
import subprocess
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).parents[2]
COMPOSE = ["docker", "compose", "--project-name", "mcp-sentinel-e2e", "--profile", "core"]
IMAGE = "mcp-sentinel/laboratory:dev"

PROBE = """
import json, socket
def reach(host, port):
    try:
        socket.create_connection((host, port), 4).close()
        return True
    except OSError:
        return False
print(json.dumps({"internet": reach("1.1.1.1", 443), "dns": reach("example.com", 443),
                  "lab": reach("lab-mcp", 9100), "database": reach("postgres", 5432)}))
"""


def docker(*arguments: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        arguments, cwd=ROOT, capture_output=True, text=True, check=check, timeout=300
    )


@pytest.fixture(scope="module")
def laboratory() -> Iterator[None]:
    docker(*COMPOSE, "up", "--detach", "--build", "--wait", "lab-mcp")
    try:
        yield
    finally:
        docker(*COMPOSE, "down", "--volumes", "--remove-orphans")


def probe(*command: str) -> dict[str, Any]:
    result: dict[str, Any] = json.loads(docker(*command, "python", "-c", PROBE).stdout)
    return result


@pytest.mark.usefixtures("laboratory")
def test_scenarios_replay_identically_over_http() -> None:
    runs = []
    for _ in range(2):
        output = docker(*COMPOSE, "run", "--rm", "--no-TTY", "simulator").stdout
        results = json.loads(output)
        assert all(result["as_expected"] for result in results)
        runs.append([(r["scenario"], [step["calls"] for step in r["steps"]]) for r in results])
    assert runs[0] == runs[1]
    assert len(runs[0]) >= 11


@pytest.mark.usefixtures("laboratory")
def test_laboratory_container_cannot_reach_internet_nor_database() -> None:
    inside = probe(*COMPOSE, "run", "--rm", "--no-TTY", "simulator")
    assert inside == {"internet": False, "dns": False, "lab": True, "database": False}


@pytest.mark.usefixtures("laboratory")
def test_probe_does_see_internet_from_an_ordinary_network() -> None:
    """Témoin : sans lui, un poste hors ligne ferait réussir le test d'isolation."""
    assert probe("docker", "run", "--rm", IMAGE)["internet"] is True


@pytest.mark.usefixtures("laboratory")
def test_vulnerable_server_is_not_published_on_the_host() -> None:
    container = docker(*COMPOSE, "ps", "--quiet", "lab-mcp").stdout.strip()
    ports = json.loads(docker("docker", "inspect", container).stdout)[0]["NetworkSettings"]["Ports"]
    assert not [binding for binding in ports.values() if binding]


@pytest.mark.usefixtures("laboratory")
def test_server_refuses_an_unexpected_host_header() -> None:
    code = (
        "import urllib.request as r, urllib.error as e\n"
        "q = r.Request('http://lab-mcp:9100/mcp', b'{}', "
        "{'Host': 'attaquant.example', 'Content-Type': 'application/json'})\n"
        "try: print(r.urlopen(q, timeout=5).status)\n"
        "except e.HTTPError as x: print(x.code)"
    )
    result = docker(*COMPOSE, "run", "--rm", "--no-TTY", "simulator", "python", "-c", code)
    assert result.stdout.strip() in {"403", "421"}
