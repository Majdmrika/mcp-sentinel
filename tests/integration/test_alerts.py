"""Alertes de Splunk : inscrites une seule fois, relues dans Splunk, jamais crues sur parole.

PostgreSQL est réel, avec le vrai rôle du récepteur. L'API REST de Splunk est simulée.
"""

import json
import os
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx2
import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine
from starlette.testclient import TestClient

from backend.core.config import Settings
from backend.database.engine import build_engine
from backend.integrations.atlas.catalogue import Catalogue
from backend.integrations.splunk.alerts import (
    CATCH_UP_SECONDS,
    MAX_SIGNAL_BYTES,
    MAX_WAITING,
    Receiver,
    create_app,
)
from backend.integrations.splunk.config import ReaderSettings
from backend.integrations.splunk.reader import SplunkReader
from backend.services.incidents import Criteria

RULE = "MCP-008 Repeated Policy Violations"
SID = "scheduler__nobody__mcp_sentinel__RMD5abc_at_1798117800_42"
PREFIX = "/servicesNS/nobody/mcp_sentinel"
CATALOGUE = Catalogue.load()
CRITERIA = Criteria.load()


def alert(**changes: Any) -> dict[str, Any]:
    return {
        "rule_id": "MCP-008",
        "rule_name": "Repeated Policy Violations",
        "severity": "medium",
        "alert_key": "MCP-008:agent-stagiaire@1798068689",
        "evidence": "5 refus en une heure",
        "first_seen": "1798068689.123456",
        "last_seen": "1798068989.5",
        "event_count": "5",
        "agent_id": "agent-stagiaire",
        "session_id": [str(uuid4()), str(uuid4())],
        "event_ids": str(uuid4()),
    } | changes


class FakeRest:
    """L'API REST de Splunk, réduite à ce que le récepteur utilise."""

    def __init__(self) -> None:
        self.runs: dict[str, tuple[dict[str, Any], list[dict[str, Any]]]] = {}
        self.failure: int | None = None
        self.requests = 0

    def add(self, sid: str, *rows: dict[str, Any], **job: Any) -> None:
        self.runs[sid] = ({"label": RULE, "isSavedSearch": True, "isDone": True} | job, list(rows))

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        self.requests += 1
        if self.failure:
            return httpx2.Response(self.failure, text="mot de passe refusé")
        path = request.url.path.removeprefix(PREFIX)
        if path == "/alerts/fired_alerts/-":
            fired = [{"sid": sid, "savedsearch_name": RULE} for sid in self.runs]
            fired += [*fired, {"sid": "autre", "savedsearch_name": "Licence Splunk à 70 %"}]
            return httpx2.Response(200, json={"entry": [{"content": item} for item in fired]})
        sid = path.split("/")[4]
        if sid not in self.runs:
            return httpx2.Response(404, json={})
        job, rows = self.runs[sid]
        if path.endswith("/results"):
            return httpx2.Response(200, json={"results": rows})
        return httpx2.Response(200, json={"entry": [{"content": job}]})


class Bench:
    def __init__(self, owner: AsyncEngine, engine: AsyncEngine) -> None:
        self.owner = owner
        self.engine = engine
        self.splunk = FakeRest()
        settings = ReaderSettings.model_validate({"reader_password": "x" * 20})
        self.reader = SplunkReader(settings, httpx2.MockTransport(self.splunk))
        self.now = 0.0
        self.start()

    def start(self, catalogue: Catalogue = CATALOGUE, criteria: Criteria = CRITERIA) -> None:
        self.receiver = Receiver(
            self.engine, self.reader, "test", catalogue, criteria, clock=lambda: self.now
        )

    async def rows(self, sql: str) -> list[tuple[Any, ...]]:
        async with self.owner.connect() as connection:
            return [tuple(row) for row in await connection.execute(text(sql))]

    async def journal(self) -> list[dict[str, Any]]:
        query = "SELECT payload FROM sentinel.event_outbox ORDER BY sequence"
        return [row[0] for row in await self.rows(query)]


@pytest.fixture(scope="module", autouse=True)
def database(settings: Settings) -> Iterator[None]:
    config = Config(str(Path(__file__).parents[2] / "alembic.ini"))
    command.upgrade(config, "head")
    yield
    command.downgrade(config, "base")


@pytest.fixture
async def bench(settings: Settings) -> AsyncIterator[Bench]:
    password = type(settings.database_password)(os.environ["TEST_ALERTS_PASSWORD"])
    update = {"database_user": "sentinel_alerts", "database_password": password}
    owner, engine = build_engine(settings), build_engine(settings.model_copy(update=update))
    async with owner.begin() as connection:
        await connection.execute(
            text(
                "TRUNCATE sentinel.notifications, sentinel.response_actions,"
                " sentinel.workflow_runs, sentinel.incident_entries, sentinel.incident_alerts,"
                " sentinel.incidents, sentinel.splunk_alerts, sentinel.agent_tokens CASCADE"
            )
        )
        await connection.execute(text("DELETE FROM sentinel.event_outbox"))
    made = Bench(owner, engine)
    yield made
    await made.reader.__aexit__()
    await engine.dispose()
    await owner.dispose()


async def test_alert_is_stored_and_reported_once(bench: Bench) -> None:
    row = alert()
    bench.splunk.add(SID, row)
    assert await bench.receiver.collect(SID) == "recorded"
    # Un nouveau passage de la règle, avec le même résultat, puis un récepteur redémarré.
    bench.splunk.add(f"{SID}3", alert())
    assert await bench.receiver.collect(f"{SID}3") == "recorded"
    bench.start()
    await bench.receiver.collect(SID)
    ((key, agents, sessions, count),) = await bench.rows(
        "SELECT alert_key, agents, cardinality(sessions), event_count FROM sentinel.splunk_alerts"
    )
    assert (key, agents, sessions, count) == (alert()["alert_key"], ["agent-stagiaire"], 2, 5)
    (event,) = await bench.journal()
    assert event["event_type"] == "mcp_alert_received"
    assert (event["rule_id"], event["severity"]) == ("MCP-008", "medium")
    assert (event["alert_status"], event["agent_id"]) == ("new", "agent-stagiaire")
    assert event["related_events"] == [row["event_ids"]]
    # Deux sessions : l'événement n'en choisit pas une au hasard.
    assert "session_id" not in event


async def test_new_alert_comes_with_what_is_known_of_its_techniques(bench: Bench) -> None:
    techniques = ["AML.T0053", "AML.T0012", "AML.T0053"]
    bench.splunk.add("a", alert(atlas_techniques=techniques))
    bench.splunk.add("b", alert(atlas_techniques=techniques, last_seen="1798069999"))
    for sid in "ab":
        await bench.receiver.collect(sid)
    received, *contexts = await bench.journal()
    assert received["event_type"] == "mcp_alert_received"
    # Une seule fois par technique, même si l'alerte continue.
    assert [event["threat"]["technique_name"] for event in contexts] == [
        "AI Agent Tool Invocation",
        "Valid Accounts",
    ]
    for event in contexts:
        assert event["event_type"] == "mcp_alert_enriched"
        for name in ("alert_id", "alert_key", "rule_id", "agent_id", "correlation_id"):
            assert event[name] == received[name]
        assert event["threat"]["source"] == "MITRE ATLAS"
        assert event["threat"]["expires"] > event["threat"]["retrieved"]


async def test_continuing_alert_explains_only_what_is_new(bench: Bench) -> None:
    later = {"last_seen": "1798069999"}
    bench.splunk.add("a", alert(atlas_techniques="AML.T0053"))
    bench.splunk.add("b", alert(atlas_techniques=["AML.T0053", "AML.T0086"], **later))
    bench.splunk.add("c", alert(atlas_techniques=["AML.T0053", "AML.T0086"], **later))
    for sid in "abc":
        await bench.receiver.collect(sid)
    received, *contexts = await bench.journal()
    assert received["atlas_techniques"] == ["AML.T0053"]
    explained = [event["threat"]["technique_id"] for event in contexts]
    assert explained == ["AML.T0053", "AML.T0086"]
    assert {event["alert_id"] for event in contexts} == {received["alert_id"]}


@pytest.mark.parametrize(
    ("catalogue", "technique", "status"),
    [
        (CATALOGUE, "AML.T9999", "unknown"),
        (CATALOGUE, "n'importe quoi", "unknown"),
        (Catalogue(None), "AML.T0053", "unavailable"),
    ],
)
async def test_missing_context_never_costs_an_alert(
    bench: Bench, catalogue: Catalogue, technique: str, status: str
) -> None:
    bench.start(catalogue)
    bench.splunk.add(SID, alert(atlas_techniques=technique))
    assert await bench.receiver.collect(SID) == "recorded"
    stored = await bench.rows("SELECT atlas_techniques FROM sentinel.splunk_alerts")
    assert stored == [([technique],)]
    _, context = await bench.journal()
    assert context["threat"] == {"status": status, "technique_id": technique}


async def test_continuing_attack_updates_its_alert(bench: Bench) -> None:
    bench.splunk.add("a", alert())
    bench.splunk.add("b", alert(event_count="9", last_seen="1798069999", severity="low"))
    bench.splunk.add("c", alert(event_count="1", last_seen="1798068000"))
    for sid in "abc":
        await bench.receiver.collect(sid)
    query = "SELECT event_count, severity FROM sentinel.splunk_alerts"
    # Ni la gravité, ni un résultat plus ancien ne modifient l'alerte.
    assert await bench.rows(query) == [(9, "medium")]
    assert len(await bench.journal()) == 1


@pytest.mark.parametrize(
    "job",
    [
        {"label": "Recherche de quelqu'un"},
        {"label": RULE, "isSavedSearch": False},
        {"label": None},
    ],
)
async def test_only_results_of_the_rules_are_accepted(bench: Bench, job: dict[str, Any]) -> None:
    bench.splunk.add(SID, alert(), **job)
    assert await bench.receiver.collect(SID) == "ignored"
    assert await bench.receiver.collect("inconnue") == "ignored"
    assert await bench.receiver.collect("../../../services/server") == "ignored"
    assert await bench.rows("SELECT 1 FROM sentinel.splunk_alerts") == []


@pytest.mark.parametrize(
    "change",
    [
        {"severity": "énorme"},
        {"alert_key": "MCP-001:autre"},
        {"rule_id": "X"},
        {"session_id": "pas-un-uuid"},
        {"evidence": "x" * 3000},
    ],
)
async def test_unreadable_result_stores_nothing(
    bench: Bench, change: dict[str, str], caplog: pytest.LogCaptureFixture
) -> None:
    bench.splunk.add(SID, alert(alert_key="MCP-008:bonne"), alert(**change))
    assert await bench.receiver.collect(SID) == "failed"
    assert await bench.rows("SELECT 1 FROM sentinel.splunk_alerts") == []
    assert next(iter(change.values())) not in caplog.text


async def test_lost_signal_is_caught_up(bench: Bench) -> None:
    bench.splunk.failure = 503
    await bench.receiver.catch_up()
    assert await bench.receiver.collect(SID) == "failed"
    assert not bench.receiver.healthy
    bench.splunk.failure = None
    bench.splunk.add("une", alert(alert_key="MCP-008:une"))
    bench.splunk.add("deux", alert(alert_key="MCP-008:deux"))
    await bench.receiver.catch_up()
    keys = await bench.rows("SELECT alert_key FROM sentinel.splunk_alerts ORDER BY alert_key")
    assert keys == [("MCP-008:deux",), ("MCP-008:une",)]
    assert bench.receiver.healthy
    bench.now += 3 * CATCH_UP_SECONDS + 1
    assert not bench.receiver.healthy


async def test_unfinished_run_is_read_later(bench: Bench) -> None:
    bench.splunk.add(SID, alert(), isDone=False)
    await bench.receiver.catch_up()
    assert not bench.receiver.healthy
    bench.splunk.add(SID, alert())
    await bench.receiver.catch_up()
    assert bench.receiver.healthy
    assert len(await bench.journal()) == 1
    assert await bench.reader.triggered() == [SID]  # ni doublon, ni alerte d'exploitation


@pytest.mark.parametrize(
    ("body", "status"),
    [
        (json.dumps({"sid": SID, "result": {"severity": "critical"}}), 202),
        (json.dumps({"sid": "../jobs"}), 400),
        (json.dumps({"sid": 12}), 400),
        ("[]", 400),
        ("pas du JSON", 400),
        ("x" * (MAX_SIGNAL_BYTES + 1), 413),
    ],
)
async def test_signal_is_only_a_signal(bench: Bench, body: str, status: int) -> None:
    client = TestClient(create_app(bench.receiver), base_url="http://alerts")
    assert client.post("/alerts", content=body).status_code == status
    assert client.get("/health").status_code == 503
    # Rien n'est inscrit à partir du contenu du signal.
    assert await bench.journal() == []
    assert bench.splunk.requests == 0


async def test_flood_of_signals_is_bounded(bench: Bench) -> None:
    accepted = [bench.receiver.signal(f"sid{number}") for number in range(MAX_WAITING + 5)]
    assert accepted.count(True) == MAX_WAITING


@pytest.mark.parametrize(
    "statement",
    [
        "DELETE FROM sentinel.splunk_alerts",
        "UPDATE sentinel.splunk_alerts SET severity = 'low'",
        "SELECT payload FROM sentinel.event_outbox",
        "SELECT * FROM sentinel.approvals",
    ],
)
async def test_receiver_can_neither_erase_alerts_nor_read_the_journal(
    bench: Bench, statement: str
) -> None:
    with pytest.raises(DBAPIError, match="permission denied"):
        async with bench.engine.begin() as connection:
            await connection.execute(text(statement))
