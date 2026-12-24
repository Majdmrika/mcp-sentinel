"""Critère de la Phase 6 : une attaque simulée est visible dans Splunk, détectée par une recherche
SPL, et produit une alerte exploitable.

Les attaques traversent une vraie passerelle, dans une pile jetable avec sa propre base. Splunk et
le récepteur d'alertes sont ceux de l'installation : ces alertes y restent visibles, comme toute
attaque du laboratoire.
"""

import json
import os
import time
from collections.abc import Iterator
from typing import Any

import pytest

from laboratory.scenarios import load_scenarios
from tests.end_to_end.test_laboratory import COMPOSE, replay, run, sql
from tests.splunk.dashboards import VIEWS, deployed, searches
from tests.splunk.server import Splunk

PROJECT = "mcp-sentinel-siem"
MAIN = "mcp-sentinel"

# Chaque fiche d'attaque nomme les règles qui doivent la reconnaître.
EXPECTED = [
    (scenario.id, rule) for scenario in load_scenarios() for rule in scenario.detection_rules
]
# Ces règles jugent une session. Les autres suivent un agent, un serveur ou les règles d'accès.
BY_SESSION = {"MCP-001", "MCP-002", "MCP-003", "MCP-004", "MCP-006", "MCP-014"}


def many(value: str | list[str] | None) -> set[str]:
    return {value} if isinstance(value, str) else set(value or ())


class Laboratory:
    """Ce que les attaques ont laissé dans le journal, et ce que Splunk en a fait."""

    def __init__(self, splunk: Splunk, results: list[dict[str, Any]]) -> None:
        rows = sql("SELECT payload FROM sentinel.event_outbox ORDER BY sequence", PROJECT)
        self.events = [json.loads(line) for line in rows.splitlines()]
        sessions: dict[str, str] = {
            event["correlation_id"]: event["session_id"]
            for event in self.events
            if "session_id" in event
        }
        self.sessions = {
            result["scenario"]: {
                sessions[record["correlation_id"]]
                for step in result["steps"]
                for record in step["evidence"]
                if record.get("correlation_id") in sessions
            }
            for result in results
        }
        self.alerts = {}
        for rule in splunk.rules:
            window = {}
            if rule == "MCP-013":
                # Le script du laboratoire libère l'outil à la fin : juger ce qui précède.
                (released,) = self.of_type("mcp_tool_released")
                window["latest_time"] = released["timestamp"]
            splunk.trigger(rule, **window)
            # La commande « savedsearch » garderait la fenêtre de la règle, sans la dernière minute.
            self.alerts[rule] = splunk.search(
                splunk.rules[rule]["search"], index_earliest="-7d", index_latest="now", **window
            )

    def of_type(self, event_type: str) -> list[dict[str, Any]]:
        return [event for event in self.events if event["event_type"] == event_type]

    def alerts_about(self, rule: str, sessions: set[str]) -> list[dict[str, Any]]:
        if rule == "MCP-010":
            # Cette alerte désigne des règles d'accès : celles que ces sessions ont rencontrées.
            met = {e.get("policy_hash") for e in self.events if e.get("session_id") in sessions}
            return [a for a in self.alerts[rule] if a["alert_key"][8:].split("@")[0] in met]
        return [a for a in self.alerts[rule] if many(a.get("session_id")) & sessions]


@pytest.fixture(scope="module")
def laboratory(splunk: Splunk, tmp_path_factory: pytest.TempPathFactory) -> Iterator[Laboratory]:
    files = "docker-compose.yml:tests/splunk/laboratory.compose.yml"
    with pytest.MonkeyPatch.context() as environment:
        environment.setitem(os.environ, "COMPOSE_FILE", files)
        siem = [*COMPOSE, "--profile", "siem"]
        try:
            run(*siem, "build", "--quiet", "gateway", "shipper")
            results = replay(PROJECT, tmp_path_factory.mktemp("rapports")).results
            run(*siem, "up", "--detach", "--no-deps", "shipper", COMPOSE_PROJECT_NAME=PROJECT)
            pending = "SELECT count(*) FROM sentinel.event_outbox WHERE delivered_at IS NULL"
            for _ in range(60):
                if sql(pending, PROJECT) == "0":
                    break
                time.sleep(1)
            time.sleep(3)
            yield Laboratory(splunk, results)
        finally:
            down = [*siem, "--profile", "lab", "--profile", "admin", "down", "--volumes"]
            run(*down, COMPOSE_PROJECT_NAME=PROJECT)


def test_every_event_is_in_splunk(splunk: Splunk, laboratory: Laboratory) -> None:
    rows = splunk.search("index=mcp_* index!=mcp_detection | stats count by event_id")
    indexed = {row["event_id"] for row in rows}
    assert len(laboratory.events) > 150
    assert {event["event_id"] for event in laboratory.events} <= indexed


@pytest.mark.parametrize(("scenario", "rule"), EXPECTED)
def test_attack_is_detected(laboratory: Laboratory, scenario: str, rule: str) -> None:
    sessions = laboratory.sessions[scenario]
    assert sessions
    found = laboratory.alerts_about(rule, sessions)
    others = [name for name in laboratory.alerts if laboratory.alerts_about(name, sessions)]
    assert found, f"alertes levées : {others}"
    assert all(alert["evidence"] for alert in found)


def test_normal_sessions_raise_nothing(laboratory: Laboratory) -> None:
    normal = {name: s for name, s in laboratory.sessions.items() if name.startswith("NOR-")}
    assert len(normal) == 6
    for scenario, sessions in normal.items():
        for rule in BY_SESSION:
            assert laboratory.alerts_about(rule, sessions) == [], (scenario, rule)


def test_alerts_reach_sentinel_once(splunk: Splunk, laboratory: Laboratory) -> None:
    """Webhook, relecture, base, journal, puis retour dans l'index mcp_incidents."""
    mine = {session for sessions in laboratory.sessions.values() for session in sessions}
    expected = {
        alert["alert_key"] for rule in BY_SESSION for alert in laboratory.alerts_about(rule, mine)
    }
    assert len(expected) >= 8
    # Un second passage de chaque règle ne doit rien ajouter.
    for rule in BY_SESSION:
        splunk.trigger(rule)
    query = "index=mcp_incidents event_type=mcp_alert_received | stats count by alert_key"
    for _ in range(40):
        received = {row["alert_key"]: int(row["count"]) for row in splunk.search(query)}
        if expected <= set(received):
            break
        time.sleep(1)
    assert expected <= set(received)
    assert {received[key] for key in expected} == {1}
    stored = sql("SELECT alert_key FROM sentinel.splunk_alerts", MAIN).splitlines()
    assert expected <= set(stored)
    assert len(stored) == len(set(stored))


@pytest.mark.parametrize("view", VIEWS)
def test_every_panel_shows_indexed_data(splunk: Splunk, laboratory: Laboratory, view: str) -> None:
    """Chaque panneau exécute sa vraie recherche, sur l'alerte et la session d'une vraie attaque."""
    (session,) = laboratory.sessions["ATT-12"]
    tokens = {
        "gravite": "*",
        "agent": "*",
        "cle": f"MCP-002:{session}",
        "alerte": "Unauthorized Tool Execution",
        "session": session,
    }
    panels = list(searches(deployed(splunk, view), tokens))
    assert len(panels) >= 6
    empty = [title for title, query in panels if not splunk.search(query, earliest_time="-7d")]
    assert empty == []
