"""La passerelle par HTTP, avec un vrai PostgreSQL et un vrai serveur MCP derrière elle."""

import asyncio
import json
import os
import socket
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import timedelta
from typing import Any

import httpx2
import pytest
import uvicorn
from alembic import command
from alembic.config import Config
from mcp.server.transport_security import TransportSecuritySettings
from sqlalchemy import text
from sqlalchemy.exc import ProgrammingError
from starlette.types import ASGIApp, Receive, Scope, Send

from backend.core.config import Settings
from backend.database.engine import build_engine
from backend.gateway import admin, tokens
from backend.gateway.app import create_app
from backend.gateway.config import GatewaySettings
from backend.security_engine.behavior import MIN_SESSIONS
from laboratory.agents.bypass import FORBIDDEN_CALL, _request
from laboratory.agents.client import Target, connect
from laboratory.agents.simulator import run_scenario
from laboratory.canaries import CANARIES
from laboratory.mcp_servers.documents import server as laboratory_server
from laboratory.scenarios import Scenario, load_scenarios

SCENARIOS = [scenario for scenario in load_scenarios() if not scenario.tampered_server]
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


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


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

    @property
    def url(self) -> str:
        return self.gateway.gateway_url

    async def token(self, agent_id: str = "agent-accueil", **changes: Any) -> str:
        settings = self.owner.model_copy(update=changes)
        engine = build_engine(self.owner)
        try:
            issued = await admin.issue_tokens(
                engine, settings, {"test": agent_id}, timedelta(minutes=5), "test"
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
def harness(settings: Settings) -> Iterator[Harness]:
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
            "upstream_url": f"http://127.0.0.1:{upstream_port}/mcp",
        }
    )
    with serve(recorder, upstream_port), serve(create_app(gateway), gateway_port):
        yield Harness(settings, gateway, recorder)
    command.downgrade(config, "base")


@pytest.mark.parametrize("scenario", SCENARIOS, ids=lambda scenario: scenario.id)
async def test_gateway_takes_the_expected_decisions(harness: Harness, scenario: Scenario) -> None:
    result = await run_scenario(scenario, harness.url, await harness.token(scenario.agent_id))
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
    elsewhere = await harness.token(gateway_url="http://autre-passerelle/mcp")
    attempts = {
        "revoked_token": revoked,
        "expired_token": expired,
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
        assert ready.json() == {"policy": True, "catalog": True, "database": True}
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
    assert "acces-production.env" in leak.text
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
