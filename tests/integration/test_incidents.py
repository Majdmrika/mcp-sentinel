"""Incidents : ouverts par les alertes graves, traités puis clos par un humain.

PostgreSQL est réel, avec le vrai rôle du récepteur. L'API REST de Splunk est simulée.
"""

import asyncio
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, IntegrityError

from backend.gateway.admin import _parser
from backend.services import incident_desk
from backend.services.incidents import Criteria, IncidentError
from tests.integration import test_alerts
from tests.integration.test_alerts import Bench, alert

database = test_alerts.database
bench = test_alerts.bench

START = 1798068689
DAY = 86400


def grave(rule: str = "MCP-002", agent: str = "agent-rh", at: int = START, **more: Any) -> Any:
    names = {
        "MCP-002": ("Unauthorized Tool Execution", "high"),
        "MCP-007": ("Data Exfiltration", "critical"),
        "MCP-008": ("Repeated Policy Violations", "medium"),
    }
    name, severity = names[rule]
    return alert(
        rule_id=rule,
        rule_name=name,
        severity=severity,
        alert_key=f"{rule}:{agent}@{at}",
        agent_id=agent,
        first_seen=str(at),
        last_seen=str(at + 60),
        **more,
    )


async def receive(bench: Bench, *rows: dict[str, Any]) -> None:
    for row in rows:
        sid = f"sid-{uuid4()}"
        bench.splunk.add(sid, row)
        assert await bench.receiver.collect(sid) == "recorded"


async def desk(bench: Bench, *arguments: str) -> str:
    options = _parser().parse_args(["incidents", *arguments])
    return await incident_desk.run(options, bench.owner, "test")


async def numbers(bench: Bench) -> list[int]:
    return [row[0] for row in await bench.rows("SELECT number FROM sentinel.incidents ORDER BY 1")]


async def gestures(bench: Bench) -> list[dict[str, Any]]:
    return [event for event in await bench.journal() if "incident" in event]


async def test_grave_alert_opens_an_incident_with_all_its_context(bench: Bench) -> None:
    session = str(uuid4())
    row = grave(
        session_id=session,
        user_id="camille.aubert",
        mcp_server="laboratoire-documents",
        atlas_techniques=["AML.T0053"],
        attack_types="unauthorized_tool",
        tools=["execute_mock_action", "read_sensitive_file"],
        resources="sensitive/salaires.csv",
    )
    await receive(bench, row)
    (event,) = await gestures(bench)
    assert event["event_type"] == "mcp_incident_opened"
    assert (event["severity"], event["reason"]) == ("high", "5 refus en une heure")
    assert (event["agent_id"], event["user_id"]) == ("agent-rh", "camille.aubert")
    assert (event["session_id"], event["alert_key"]) == (session, row["alert_key"])
    assert event["related_events"] == [row["event_ids"]]
    assert event["atlas_techniques"] == ["AML.T0053"]
    incident = event["incident"]
    assert incident["title"] == "Unauthorized Tool Execution : agent-rh"
    assert (incident["status"], incident["action"]) == ("new", "opened")
    assert (incident["subject"], incident["playbook"]) == ("agent:agent-rh", "acces-interdit")
    assert incident["attack_types"] == ["unauthorized_tool"]
    assert incident["tools"] == ["execute_mock_action", "read_sensitive_file"]
    assert incident["resources"] == ["sensitive/salaires.csv"]
    shown = await desk(bench, "show", str(incident["number"]))
    for expected in (
        "Gravité haute, nouveau, suivi par personne",
        "incident_response/playbooks/acces-interdit.md",
        "sensitive/salaires.csv",
        "5 refus en une heure",
        row["alert_key"],
        session,
        "AML.T0053",
        "ouvert, MCP Sentinel",
    ):
        assert expected in shown


async def test_alerts_about_the_same_agent_share_one_incident(bench: Bench) -> None:
    await receive(
        bench,
        # Trop peu grave pour en ouvrir un, et arrivée avant lui : elle reste une simple alerte.
        grave("MCP-008", at=START - 60),
        grave("MCP-002"),
        grave("MCP-008", at=START + 300),
        grave("MCP-007", at=START + 600),
        grave("MCP-002", agent="agent-accueil"),
    )
    rows = await bench.rows(
        "SELECT subject, severity, revision, count(*) FROM sentinel.incidents"
        " JOIN sentinel.incident_alerts USING (incident_id)"
        " GROUP BY incident_id ORDER BY number"
    )
    # La gravité est celle de la pire alerte.
    assert rows == [("agent:agent-rh", "critical", 3, 3), ("agent:agent-accueil", "high", 1, 1)]
    actions = [event["incident"]["action"] for event in await gestures(bench)]
    assert actions == ["opened", "alert_added", "alert_added", "opened"]


async def test_simultaneous_alerts_do_not_open_two_incidents(bench: Bench) -> None:
    for number in range(8):
        bench.splunk.add(f"sid{number}", grave(at=START + number))
    outcomes = await asyncio.gather(*(bench.receiver.collect(f"sid{n}") for n in range(8)))
    assert set(outcomes) == {"recorded"}
    assert len(await numbers(bench)) == 1
    revisions = [event["incident"]["revision"] for event in await gestures(bench)]
    assert sorted(revisions) == list(range(1, 9))


async def test_old_incident_does_not_swallow_a_new_attack(bench: Bench) -> None:
    await receive(bench, grave(), grave(at=START + 3 * DAY))
    assert len(await numbers(bench)) == 2


async def test_alert_without_a_single_agent_designates_its_server(bench: Bench) -> None:
    several = {"agent_id": ["agent-rh", "agent-accueil"]}
    await receive(
        bench,
        grave() | several | {"mcp_server": "laboratoire-documents"},
        grave("MCP-007") | several,
    )
    subjects = await bench.rows("SELECT subject FROM sentinel.incidents ORDER BY number")
    assert subjects == [("server:laboratoire-documents",), ("rule:MCP-007",)]


async def test_criteria_decide_which_alerts_open_an_incident(bench: Bench) -> None:
    criteria = Criteria(
        minimum_severity="critical", always=frozenset({"MCP-008"}), never=frozenset({"MCP-007"})
    )
    bench.start(criteria=criteria)
    await receive(bench, grave("MCP-002"), grave("MCP-007"))
    assert await numbers(bench) == []
    await receive(bench, grave("MCP-008"))
    assert len(await numbers(bench)) == 1


async def test_analyst_opens_an_incident_for_a_lesser_alert(bench: Bench) -> None:
    row = grave("MCP-008")
    await receive(bench, row)
    assert await numbers(bench) == []
    arguments = ("open", row["alert_key"], "--by", "Alix", "--reason", "Refus inhabituels")
    await desk(bench, *arguments)
    (event,) = await gestures(bench)
    assert (event["incident"]["author"], event["reason"]) == ("Alix", "Refus inhabituels")
    assert event["source_component"] == "gateway_admin"
    with pytest.raises(IncidentError, match="déjà suivie"):
        await desk(bench, *arguments)
    with pytest.raises(IncidentError, match="alerte inconnue"):
        await desk(bench, "open", "MCP-008:inconnue", "--by", "Alix", "--reason", "x")


async def test_incident_is_followed_until_a_human_closes_it(bench: Bench) -> None:
    await receive(bench, grave())
    (number,) = map(str, await numbers(bench))
    await desk(bench, "take", number, "--by", "Alix")
    key = "sk-proj-" + "a1B2c3D4e5F6g7H8i9J0"
    await desk(bench, "note", number, "--by", "Alix", "--text", f"Clé trouvée : api_key={key}")
    await desk(
        bench, "close", number, "--by", "Alix", "--verdict", "exercise", "--summary", "Essai prévu"
    )
    taken, noted, closed = (await gestures(bench))[1:]
    assert (taken["incident"]["status"], taken["incident"]["assignee"]) == ("in_progress", "Alix")
    assert "[masqué" in noted["reason"]
    assert key not in str(await bench.journal())
    assert key not in str(await bench.rows("SELECT text FROM sentinel.incident_entries"))
    assert closed["event_type"] == "mcp_incident_closed"
    assert closed["incident"]["verdict"] == "exercise"
    assert datetime.fromisoformat(closed["incident"]["closed_at"]) <= datetime.now(UTC)
    assert "Aucun incident" in await desk(bench, "list")
    assert "exercice" in await desk(bench, "list", "--closed")

    for refused in (
        ("take", number, "--by", "Alix"),
        ("note", number, "--by", "Alix", "--text", "trop tard"),
        ("close", number, "--by", "Alix", "--verdict", "confirmed", "--summary", "encore"),
    ):
        with pytest.raises(IncidentError, match="est clos"):
            await desk(bench, *refused)
    await desk(bench, "reopen", number, "--by", "Camille", "--reason", "Nouvel élément")
    with pytest.raises(IncidentError, match="n'est pas clos"):
        await desk(bench, "reopen", number, "--by", "Camille", "--reason", "x")
    state = await bench.rows(
        "SELECT status, assignee, verdict, summary, closed_at, closed_by, revision"
        " FROM sentinel.incidents"
    )
    assert state == [("in_progress", "Camille", None, None, None, None, 5)]
    history = await bench.rows("SELECT action FROM sentinel.incident_entries ORDER BY revision")
    assert [row[0] for row in history] == ["opened", "taken", "noted", "closed", "reopened"]


async def test_nobody_closes_without_a_name_or_a_reason(bench: Bench) -> None:
    await receive(bench, grave())
    (number,) = map(str, await numbers(bench))
    for by, summary in (("  ", "conclusion"), ("Alix", "  ")):
        with pytest.raises(IncidentError, match="doit compter"):
            await desk(
                bench, "close", number, "--by", by, "--verdict", "confirmed", "--summary", summary
            )
    with pytest.raises(IncidentError, match="inconnu"):
        await desk(bench, "show", "999999999")
    assert len(await gestures(bench)) == 1


async def test_continuing_attack_stays_in_its_incident_while_it_is_open(bench: Bench) -> None:
    row = grave()
    await receive(bench, row, row | {"last_seen": str(START + 2 * DAY)})
    assert len(await numbers(bench)) == 1
    assert len(await gestures(bench)) == 1
    ((last,),) = await bench.rows("SELECT last_alert_at FROM sentinel.incidents")
    assert last.timestamp() == START + 2 * DAY


async def test_attack_that_resumes_after_closing_opens_a_new_incident(bench: Bench) -> None:
    row = grave()
    await receive(bench, row)
    (first,) = await numbers(bench)
    close = ("close", str(first), "--by", "Alix", "--verdict", "confirmed", "--summary", "Bloquée")
    await desk(bench, *close)
    # Mêmes faits, relus par la règle : rien de neuf depuis la clôture.
    await receive(bench, row | {"last_seen": str(START + 90)})
    assert len(await numbers(bench)) == 1
    later = str(datetime.now(UTC).timestamp() + 60)
    await receive(bench, row | {"last_seen": later})
    _, second = await numbers(bench)
    event = (await gestures(bench))[-1]
    assert f"après la clôture de l'incident {first}" in event["reason"]
    shown = await desk(bench, "show", str(second))
    assert f"{first} : Unauthorized Tool Execution : agent-rh (même sujet, attaque" in shown


async def test_incidents_on_the_same_resource_are_brought_together(bench: Bench) -> None:
    await receive(
        bench,
        grave(resources="sensitive/salaires.csv"),
        grave(agent="agent-accueil", resources=["public/guide.md", "sensitive/salaires.csv"]),
        grave(agent="agent-stagiaire", resources="public/guide.md"),
    )
    first, second, _ = await numbers(bench)
    shown = await desk(bench, "show", str(second))
    assert f"{first} : Unauthorized Tool Execution : agent-rh (même ressource, nouveau)" in shown
    assert "agent-stagiaire" not in shown


async def test_strange_clues_never_cost_an_alert(bench: Bench) -> None:
    await receive(bench, grave(resources=["x" * 5000] * 500, tools="\x1b[31moutil"))
    ((resources,),) = await bench.rows("SELECT resources FROM sentinel.splunk_alerts")
    assert (len(resources), len(resources[0])) == (100, 200)


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE sentinel.incidents SET status = 'closed'",
        "UPDATE sentinel.incidents SET assignee = 'agent'",
        "INSERT INTO sentinel.incidents (incident_id, title, subject, severity, status, opened_by,"
        " last_alert_at) VALUES (gen_random_uuid(), 't', 's', 'low', 'closed', 'x', now())",
        "DELETE FROM sentinel.incidents",
        "DELETE FROM sentinel.incident_alerts",
        "UPDATE sentinel.incident_entries SET text = 'rien'",
        "DELETE FROM sentinel.incident_entries",
        "SELECT text FROM sentinel.incident_entries",
    ],
)
async def test_receiver_can_neither_close_nor_rewrite_an_incident(
    bench: Bench, statement: str
) -> None:
    with pytest.raises(DBAPIError, match="permission denied"):
        async with bench.engine.begin() as connection:
            await connection.execute(text(statement))


async def test_database_refuses_an_unexplained_closure(bench: Bench) -> None:
    await receive(bench, grave())
    with pytest.raises(IntegrityError, match="closed_with_reason"):
        async with bench.owner.begin() as connection:
            await connection.execute(text("UPDATE sentinel.incidents SET status = 'closed'"))
