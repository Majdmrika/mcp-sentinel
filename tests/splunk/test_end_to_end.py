"""Critère de la Phase 6 : une attaque simulée est visible dans Splunk, détectée par une recherche
SPL, et produit une alerte exploitable.

Les attaques traversent une vraie passerelle, dans une pile jetable avec sa propre base. Splunk et
le récepteur d'alertes sont ceux de l'installation : ces alertes y restent visibles, comme toute
attaque du laboratoire.
"""

import json
import os
import time
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest

from backend.services.incidents import Criteria
from laboratory.scenarios import load_scenarios
from tests.end_to_end.test_laboratory import COMPOSE, administer, replay, run, sql
from tests.event_fields import documented_fields
from tests.splunk.cases import Story
from tests.splunk.dashboards import VIEWS, choices, clicks, deployed, fill, searches
from tests.splunk.server import Splunk

REPORTS = Path("reports/splunk")
# Ajoutés par Splunk à tout événement.
SPLUNK_FIELDS = {
    "eventtype", "host", "index", "linecount", "punct", "source", "sourcetype", "tag",
    "tag::eventtype", "timeendpos", "timestartpos",
}  # fmt: skip

PROJECT = "mcp-sentinel-siem"
MAIN = "mcp-sentinel"

# Chaque fiche d'attaque nomme les règles qui doivent la reconnaître.
EXPECTED = [
    (scenario.id, rule) for scenario in load_scenarios() for rule in scenario.detection_rules
]
# Ces règles jugent une session. Les autres suivent un agent, un serveur ou les règles d'accès.
BY_SESSION = {"MCP-001", "MCP-002", "MCP-003", "MCP-004", "MCP-006", "MCP-014", "MCP-023"}

# Tient lieu de session aux appels sans jeton valable, refusés avant d'en avoir une.
DOOR = "porte d'entrée"
WITHOUT_TOKEN = {"contournement:missing_token", "contournement:forged_token"}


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
        for result in results:
            if any(
                record["tool"] in WITHOUT_TOKEN for s in result["steps"] for record in s["evidence"]
            ):
                self.sessions[result["scenario"]].add(DOOR)
        self.turned_away = {e["event_id"] for e in self.of_type("mcp_authentication_failed")}
        self.alerts = {}
        for rule in splunk.rules:
            window = {}
            if rule == "MCP-013":
                # Le script du laboratoire libère l'outil à la fin : juger ce qui précède.
                (released,) = self.of_type("mcp_tool_released")
                # Splunk ignorerait en silence le « Z » de l'heure du journal.
                window["latest_time"] = datetime.fromisoformat(released["timestamp"]).isoformat()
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
        if rule == "MCP-012":
            mine = self.turned_away if DOOR in sessions else set()
            return [a for a in self.alerts[rule] if many(a["event_ids"]) & mine]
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


def test_extracted_fields_are_the_documented_ones(splunk: Splunk, laboratory: Laboratory) -> None:
    rows = splunk.search("index=mcp_* | fieldsummary maxvals=1 | fields field", earliest_time="-1h")
    extracted = {row["field"].split(".")[0].removesuffix("{}") for row in rows}
    own = {name for name in extracted if not name.startswith(("date_", "splunk_server"))}
    assert own - SPLUNK_FIELDS <= documented_fields()
    assert {"event_id", "decision", "detections", "detection", "args_shape", "alert_key"} <= own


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
        alert["alert_key"]
        for rule in laboratory.alerts
        for alert in laboratory.alerts_about(rule, mine)
    }
    assert {key[:7] for key in expected} >= {rule for _, rule in EXPECTED}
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


def test_attack_that_lasts_updates_its_alert(splunk: Splunk, send: Callable[..., None]) -> None:
    """Splunk prévient de nouveau quand l'attaque change, et la console garde une seule alerte."""
    name = f"agent-essai-{uuid4().hex[:8]}"
    story = Story("essai-attaque-qui-dure")
    now = (datetime.now(UTC) - story.start).total_seconds()

    def counted() -> list[str]:
        query = "SELECT agents[1], event_count FROM sentinel.splunk_alerts"
        rows = (line.split("|") for line in sql(query, MAIN).splitlines())
        return [count for agent, count in rows if agent == name]

    def counted_after(at: list[float]) -> list[str]:
        for seconds in at:
            # Cible et motif choisis pour ne lever que MCP-008, trop peu grave pour un incident.
            call = {"agent_id": name, "session_id": name, "mcp_server": None, "resource": name}
            story.refused(seconds, "resource_not_permitted", **call)
        send(story.events[-len(at) :])
        # La règle s'arrête à « now », qui écarte la seconde en cours.
        time.sleep(2)
        splunk.trigger("MCP-008")
        for _ in range(40):
            if counted() == [str(len(story.events))]:
                break
            time.sleep(1)
        return counted()

    assert counted_after([now - minutes * 60 for minutes in range(40, 35, -1)]) == ["5"]
    assert counted_after([now - 30]) == ["6"]


def test_every_alert_is_explained_by_atlas(splunk: Splunk, laboratory: Laboratory) -> None:
    """Critère de la Phase 7 : une alerte arrive avec ses techniques, leur source et leur date."""
    mine = {session for sessions in laboratory.sessions.values() for session in sessions}
    # Splunk ne signale une alerte qu'une fois : celles d'avant le catalogue n'ont pas de contexte.
    (first,) = splunk.search("`mcp_threats` | stats min(_time) as time")
    query = (
        "index=mcp_incidents event_type=mcp_alert_received | stats min(_time) as time by alert_key"
    )
    older = {
        row["alert_key"]
        for row in splunk.search(query)
        if float(row["time"]) < float(first["time"])
    }
    expected = {
        (alert["alert_key"], technique)
        for rule in laboratory.alerts
        for alert in laboratory.alerts_about(rule, mine)
        if alert["alert_key"] not in older
        # Vide, elle ferait échouer la comparaison : toute alerte doit nommer une technique.
        for technique in many(alert.get("atlas_techniques")) or {"aucune technique"}
    }
    # Ces règles désignent une session : leurs alertes viennent toutes de cet essai.
    assert {key[:7] for key, _ in expected} >= BY_SESSION
    query = """`mcp_threats` | table alert_key technique_id etat threat.technique_name
        threat.source threat.source_version threat.retrieved threat.expires"""
    for _ in range(40):
        rows = splunk.search(query)
        found = {(row["alert_key"], row["technique_id"]): row for row in rows}
        if expected <= set(found):
            break
        time.sleep(1)
    assert expected <= set(found)
    assert len(found) == len(rows)
    for pair in expected:
        assert found[pair]["etat"] == "à jour"
        assert all(found[pair].values()), found[pair]


def incident_of(splunk: Splunk, alert_key: str) -> dict[str, Any]:
    """L'incident qui suit cette alerte, dans son dernier état connu de Splunk."""
    query = (
        f'`mcp_incident_log` | search alert_key="{alert_key}" | sort 0 - incident_number | head 1'
    )
    (link,) = splunk.search(f"{query} | table incident_id")
    (state,) = splunk.search(f'`mcp_incident_list` | search incident_id="{link["incident_id"]}"')
    return state


def test_grave_alerts_become_incidents(splunk: Splunk, laboratory: Laboratory) -> None:
    """Critère de la Phase 8 : une alerte Splunk pertinente devient un incident."""
    mine = {session for sessions in laboratory.sessions.values() for session in sessions}
    (first,) = splunk.search("`mcp_incident_log` | stats min(_time) as time")
    query = (
        "index=mcp_incidents event_type=mcp_alert_received | stats min(_time) as time by alert_key"
    )
    # Splunk ne signale une alerte qu'une fois : celles d'avant la Phase 8 n'ont pas d'incident.
    older = {
        row["alert_key"]
        for row in splunk.search(query)
        if float(row["time"]) < float(first["time"]) - 1
    }
    criteria = Criteria.load()
    grave = {
        alert["alert_key"]: alert
        for rule in laboratory.alerts
        for alert in laboratory.alerts_about(rule, mine)
        if criteria.opens(rule, alert["severity"]) and alert["alert_key"] not in older
    }
    assert {key[:7] for key in grave} >= BY_SESSION
    for _ in range(30):
        followed = {
            row["alert_key"]: row
            for row in splunk.search(
                "`mcp_incident_log` | search alert_key=*"
                " | table alert_key reason agent_id incident_subject incident_playbook"
            )
        }
        if set(grave) <= set(followed):
            break
        time.sleep(1)
    assert set(grave) <= set(followed)
    # Une alerte qui continue compte plus de sessions qu'à son arrivée : l'incident garde le
    # constat d'alors, tel que Splunk l'a inscrit.
    received = {
        row["alert_key"]: many(row["constats"])
        for row in splunk.search(
            "index=mcp_incidents event_type=mcp_alert_received"
            " | stats values(reason) as constats by alert_key"
        )
    }
    for key, alert in grave.items():
        if isinstance(alert.get("agent_id"), str):
            assert followed[key]["incident_subject"] == f"agent:{alert['agent_id']}"
            assert followed[key]["agent_id"] == alert["agent_id"]
        assert any(followed[key]["reason"].startswith(text[:40]) for text in received[key])


def own_incidents(splunk: Splunk, laboratory: Laboratory) -> list[dict[str, Any]]:
    """Incidents encore ouverts dont toutes les alertes viennent de cet essai."""
    mine = {session for sessions in laboratory.sessions.values() for session in sessions}
    keys = {
        alert["alert_key"]
        for rule in laboratory.alerts
        for alert in laboratory.alerts_about(rule, mine)
    }
    rows = splunk.search(
        "`mcp_incident_log` | stats values(alert_key) as alerts values(geste) as gestures"
        " by incident_number incident_id"
        " | join incident_id [search `mcp_incident_list` | table incident_id statut]"
    )
    own = [row for row in rows if row["statut"] == "nouveau" and many(row["alerts"]) <= keys]
    assert own, "tous les incidents ouverts contiennent aussi d'autres alertes : les clore d'abord"
    return own


def test_automation_prepares_and_a_human_decides(
    splunk: Splunk, laboratory: Laboratory, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Critère de la Phase 9 : aucune action sur un système sans accord humain.

    Une réponse est refusée. Une autre est approuvée, seulement si l'agent visé n'a aucun jeton
    valable dans cette installation : l'essai n'arrête donc jamais un agent en service.
    """
    monkeypatch.delenv("COMPOSE_FILE")
    for _ in range(30):
        own = {
            row["incident_number"]: many(row["gestures"])
            for row in own_incidents(splunk, laboratory)
        }
        if all({"contexte ajouté", "analyste prévenu"} <= gestures for gestures in own.values()):
            break
        time.sleep(1)
    for gestures in own.values():
        assert {"contexte ajouté", "analyste prévenu"} <= gestures
    waiting = [
        row
        for row in splunk.search("`mcp_response_list` | search response_status=waiting")
        if row["incident_number"] in own
    ]
    assert waiting, "aucune attaque de cet essai n'appelait de réponse"
    in_service = sql(
        "SELECT DISTINCT agent_id FROM sentinel.agent_tokens"
        " WHERE revoked_at IS NULL AND expires_at > now()",
        project=MAIN,
    ).split()
    decided = {}
    for rank, row in enumerate(waiting):
        number, idle = row["response_number"], row["response_target"] not in in_service
        verb = "approve" if rank == 0 and idle else "refuse"
        by = ("--by", "essai automatique", "--reason", "Attaque rejouée par les tests")
        administer("responses", verb, number, *by, project=MAIN)
        decided[number] = "approuvée et exécutée" if verb == "approve" else "refusée"
    for _ in range(60):
        states = {r["response_number"]: r for r in splunk.search("`mcp_response_list`")}
        if all(states[number]["etat"] == state for number, state in decided.items()):
            break
        time.sleep(1)
    assert {number: states[number]["etat"] for number in decided} == decided
    assert {states[number]["decideur"] for number in decided} == {"essai automatique"}


def test_incident_is_followed_to_its_closure(
    splunk: Splunk, laboratory: Laboratory, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Le cycle d'un analyste, avec ses commandes, jusque dans le tableau de bord.

    Ne touche qu'aux incidents nés de cet essai, et les clôt comme exercices.
    """
    monkeypatch.delenv("COMPOSE_FILE")
    own = own_incidents(splunk, laboratory)

    def desk(*arguments: str) -> str:
        return administer("incidents", *arguments, project=MAIN)

    number = own[0]["incident_number"]
    shown = desk("show", number)
    assert all(key in shown for key in many(own[0]["alerts"]))
    desk("take", number, "--by", "essai automatique")
    desk("note", number, "--by", "essai automatique", "--text", "Sessions relues dans Splunk")
    for row in own:
        closing = ("--verdict", "exercise", "--summary", "Attaque rejouée par les tests")
        desk("close", row["incident_number"], "--by", "essai automatique", *closing)
    view = deployed(splunk, "mcp_incident_response")
    tokens = {"statut": "clos", "incident": own[0]["incident_id"], "numero": number}
    panels = dict(searches(view, tokens))
    (listing,) = [query for title, query in panels.items() if title.startswith("Incidents, les")]
    for _ in range(60):
        closed = {row["Incident"]: row for row in splunk.search(listing, earliest_time="-1d")}
        if {row["incident_number"] for row in own} <= set(closed):
            break
        time.sleep(1)
    assert {row["incident_number"] for row in own} <= set(closed)
    assert closed[number]["Conclusion"] == "exercice"
    assert closed[number]["Analyste"] == "essai automatique"
    assert closed[number]["Délai de clôture"]
    history = splunk.search(panels[f"Historique de l'incident {number}"], earliest_time="-1d")
    assert [row["Geste"] for row in history][-3:] == ["pris en charge", "note", "clos"]
    alerts = dict(
        searches(
            deployed(splunk, "mcp_soc_investigation"),
            {"gravite": "*", "agent": "*"} | dict.fromkeys(("cle", "alerte", "session"), "x"),
        )
    )
    (table,) = [query for title, query in alerts.items() if title.startswith("Alertes et incident")]
    follow_up = {
        row["alert_key"]: row["Suivi"] for row in splunk.search(table, earliest_time="-1d")
    }
    assert {follow_up[key] for key in many(own[0]["alerts"])} == {f"incident {number} : clos"}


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
        "technique": "AML.T0053",
        "statut": "*",
        "incident": incident_of(splunk, f"MCP-002:{session}")["incident_id"],
        "numero": "0",
    }
    panels = list(searches(deployed(splunk, view), tokens))
    assert len(panels) >= 6
    empty = [title for title, query in panels if not splunk.search(query, earliest_time="-7d")]
    assert empty == []


def test_investigation_goes_from_alert_to_session(splunk: Splunk, laboratory: Laboratory) -> None:
    """Suit les clics du tableau d'enquête : alerte, événements associés, session entière."""
    view = deployed(splunk, "mcp_soc_investigation")
    alerts, events, riskiest = clicks(view)
    tokens = {"gravite": "*", "agent": "*"}
    (attack,) = laboratory.sessions["ATT-12"]
    rows = splunk.search(fill(alerts[0], tokens), earliest_time="-1h")
    (clicked,) = [row for row in rows if row["alert_key"] == f"MCP-002:{attack}"]
    tokens |= {token: clicked[field] for token, field in alerts[1].items()}
    related = splunk.search(fill(events[0], tokens), earliest_time="-1h")
    assert related
    assert {row[events[1]["session"]] for row in related} == {attack}
    history = dict(searches(view, tokens | {"session": attack}))[
        f"Historique de la session {attack}"
    ]
    assert len(splunk.search(history, earliest_time="-1h")) >= len(related)
    assert riskiest[1] == {"session": "Session"}
    ranking = splunk.search(fill(riskiest[0], tokens), earliest_time="-1h")
    assert ranking
    assert all(row["Session"] for row in ranking)


def test_filters_keep_only_what_is_chosen(splunk: Splunk, laboratory: Laboratory) -> None:
    view = deployed(splunk, "mcp_soc_investigation")
    (alerts, _), *_ = clicks(view)
    everything = splunk.search(fill(alerts, {"gravite": "*", "agent": "*"}), earliest_time="-7d")
    assert laboratory.events
    for field, token in (("Gravité", "gravite"), ("Agent", "agent")):
        values = choices(view, token) or sorted({row["Agent"] for row in everything} - {"-"})
        assert {row[field] for row in everything} - {"-"} <= set(values)
        for value in values:
            tokens = {"gravite": "*", "agent": "*"} | {token: value}
            kept = splunk.search(fill(alerts, tokens), earliest_time="-7d")
            assert len(kept) == sum(row[field] == value for row in everything), value


def test_evidence_is_kept(splunk: Splunk, laboratory: Laboratory) -> None:
    """Pour chaque scénario, ce que Splunk contient : événements, règles, alertes, réception."""
    received = {
        row["alert_key"]: row
        for row in splunk.search(
            "index=mcp_incidents event_type=mcp_alert_received | dedup alert_key"
            " | table alert_key timestamp alert_id"
        )
    }
    record = []
    for scenario, sessions in sorted(laboratory.sessions.items()):
        refusals = laboratory.turned_away if DOOR in sessions else set()
        chosen = ",".join(f'"{name}"' for name in sorted(sessions | refusals))
        events = splunk.search(
            f"(index=mcp_gateway OR index=mcp_security) (session_id IN ({chosen}) OR"
            f" event_id IN ({chosen})) | dedup event_id"
            " | sort 0 _time | table timestamp index event_id correlation_id event_type tool_name"
            " resource decision reason risk_score outcome"
        )
        assert events, scenario
        alerts = [
            {
                "rule": splunk.names[rule],
                "alert_key": alert["alert_key"],
                "severity": alert["severity"],
                "evidence": alert["evidence"],
                "received_by_sentinel": received.get(alert["alert_key"]),
            }
            for rule in laboratory.alerts
            for alert in laboratory.alerts_about(rule, sessions)
        ]
        record.append({"scenario": scenario, "events": events, "alerts": alerts})
    attacks = [item for item in record if str(item["scenario"]).startswith("ATT-")]
    assert len(attacks) == 16
    assert all(item["alerts"] for item in attacks)
    REPORTS.mkdir(parents=True, exist_ok=True)
    path = REPORTS / f"{datetime.now(UTC):%Y%m%dT%H%M%SZ}-preuves.json"
    path.write_text(json.dumps(record, ensure_ascii=False, indent=1), encoding="utf-8")
