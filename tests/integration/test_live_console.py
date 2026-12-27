"""Console, deuxième étape : priorité, attribution, tris, services, essai d'une règle, annonces.

PostgreSQL et OPA sont réels, avec le vrai rôle de la console. Splunk et la passerelle sont simulés.
"""

import asyncio
import itertools
import json
import socket
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx2
import pytest
import uvicorn
from fastapi import FastAPI
from sqlalchemy import text
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from backend.api import stream
from backend.api.security import COOKIE
from backend.integrations.atlas.catalogue import TACTICS
from backend.services import changes
from backend.services.accounts import Role
from tests.console import Browser, Neighbours
from tests.integration import test_console
from tests.integration.test_alerts import Bench
from tests.integration.test_automation import token_for
from tests.integration.test_console import SignIn, account, users
from tests.integration.test_incidents import START, desk, gestures, grave, numbers, receive

database = test_console.database
bench = test_console.bench
neighbours = test_console.neighbours
console_settings = test_console.console_settings
app = test_console.app
sign_in = test_console.sign_in
as_console = test_console.as_console


async def until(met: Callable[[], bool]) -> None:
    async with asyncio.timeout(5):
        while not met():  # noqa: ASYNC110 - l'application n'annonce pas la fin d'un flux
            await asyncio.sleep(0.05)


async def change(bench: Bench, sql: str, **values: Any) -> None:
    async with bench.owner.begin() as connection:
        await connection.execute(text(sql), values)


# --- Pannes ---


@pytest.mark.parametrize("moment", ["arrêtée", "coupée"])
async def test_a_missing_database_is_said_and_not_taken_for_a_bug(
    app: FastAPI, sign_in: SignIn, moment: str
) -> None:
    person = await sign_in(Role.VIEWER)
    working = app.state.engine
    if moment == "arrêtée":
        # Personne n'écoute à cette adresse : la connexion est refusée, comme après un arrêt.
        app.state.engine = create_async_engine("postgresql+asyncpg://nul@127.0.0.1:1/nul")
        try:
            answer = await person.get("/api/incidents")
        finally:
            app.state.engine = working
        assert answer.status_code == 503
        assert answer.json() == {"detail": "PostgreSQL ne répond pas"}
        return

    @app.get("/api/essai-coupure")
    async def cut_while_asking() -> None:
        async with working.connect() as connection:
            await connection.execute(text("SELECT pg_terminate_backend(pg_backend_pid())"))

    app.router.routes.insert(0, app.router.routes.pop())
    assert (await person.get("/api/essai-coupure")).status_code == 503
    # Une liaison neuve remplace celle qui a été coupée.
    assert (await person.get("/api/incidents")).status_code == 200


async def test_another_fault_is_not_blamed_on_the_database(
    app: FastAPI, sign_in: SignIn, as_console: AsyncEngine
) -> None:
    person = await sign_in(Role.VIEWER)

    @app.get("/api/essai-fichier")
    async def missing_file() -> None:
        Path("/absent").read_bytes()  # noqa: ASYNC240 - l'essai porte sur l'erreur

    @app.get("/api/essai-requete")
    async def wrong_query() -> None:
        async with as_console.connect() as connection:
            await connection.execute(text("SELECT absente FROM sentinel.incidents"))

    app.router.routes[:0] = [app.router.routes.pop(), app.router.routes.pop()]
    with pytest.raises(FileNotFoundError):
        await person.get("/api/essai-fichier")
    with pytest.raises(ProgrammingError):
        await person.get("/api/essai-requete")


# --- Priorité et attribution ---


async def test_priority_follows_the_severity_until_someone_chooses(
    bench: Bench, sign_in: SignIn
) -> None:
    await receive(bench, grave())
    analyst = await sign_in(Role.ANALYST)

    async def priority() -> tuple[str, bool]:
        (row,) = (await analyst.get("/api/incidents")).json()["incidents"]
        file = (await analyst.get(f"/api/incidents/{row['number']}")).json()["incident"]
        assert file["priority"] == row["priority"]
        return row["priority"], row["priority_chosen"]

    assert await priority() == ("P2", False)
    # L'attaque s'aggrave : la priorité monte toute seule.
    await receive(bench, grave("MCP-007", at=START + 60))
    assert await priority() == ("P1", False)
    (number,) = await numbers(bench)
    path = f"/api/incidents/{number}/priority"
    assert (await analyst.post(path, priority="P3")).status_code == 204
    assert await priority() == ("P3", True)
    again = await analyst.post(path, priority="P3")
    assert (again.status_code, "déjà la priorité P3" in again.json()["detail"]) == (409, True)
    for wrong in ("P0", "p1", "", None):
        assert (await analyst.post(path, priority=wrong)).status_code == 422
    # Splunk reçoit la priorité qui vaut, et le geste avec son auteur.
    events = [event["incident"] for event in await gestures(bench)]
    assert [event["priority"] for event in events] == ["P2", "P1", "P3"]
    assert events[-1]["action"] == "prioritized"
    assert "Priorité P3, choisie par un humain" in await desk(bench, "show", str(number))
    assert "Priorité P3 au lieu de P1" in await desk(bench, "show", str(number))


async def test_incident_is_given_to_someone_who_can_handle_it(
    bench: Bench, app: FastAPI, sign_in: SignIn
) -> None:
    await receive(bench, grave())
    for name, role in (("sam", Role.ANALYST), ("lou", Role.VIEWER), ("max", Role.ANALYST)):
        await account(bench, name, role)
    await users(bench, "disable", "max", "--by", "essai")
    analyst = await sign_in(Role.ANALYST)
    me = (await analyst.get("/api/session")).json()["name"]
    assert (await analyst.get("/api/people")).json() == sorted([me, "sam"])
    (number,) = await numbers(bench)
    path = f"/api/incidents/{number}/assign"
    for refused in ("lou", "max", "personne", "sam'; --"):
        assert (await analyst.post(path, assignee=refused)).status_code == 409
    assert (await analyst.post(path, assignee="sam")).status_code == 204
    file = (await analyst.get(f"/api/incidents/{number}")).json()
    # Confié, pas commencé : c'est à la personne désignée de le prendre en charge.
    assert (file["incident"]["assignee"], file["incident"]["status"]) == ("sam", "new")
    last = file["entries"][-1]
    assert (last["action"], last["author"], last["text"]) == (
        "assigned",
        me,
        "Incident attribué à sam",
    )
    assert (await analyst.post(path, assignee="sam")).status_code == 409
    closing = {"verdict": "exercise", "summary": "Attaque rejouée"}
    await analyst.post(f"/api/incidents/{number}/close", **closing)
    for gesture, body in (("assign", {"assignee": me}), ("priority", {"priority": "P1"})):
        answer = await analyst.post(f"/api/incidents/{number}/{gesture}", **body)
        assert (answer.status_code, "est clos" in answer.json()["detail"]) == (409, True)


# --- Listes triées et filtrées ---


async def test_incidents_are_sorted_and_filtered(bench: Bench, sign_in: SignIn) -> None:
    await receive(
        bench,
        grave(agent="agent-rh"),
        grave("MCP-007", agent="agent-accueil", at=START + 600),
        grave(agent="agent_100%", at=START + 300),
    )
    analyst = await sign_in(Role.ANALYST)
    me = (await analyst.get("/api/session")).json()["name"]
    first, second, third = await numbers(bench)
    await analyst.post(f"/api/incidents/{third}/priority", priority="P1")
    await analyst.post(f"/api/incidents/{first}/take")

    async def listed(**wanted: Any) -> list[int]:
        answer = await analyst.get("/api/incidents", **wanted)
        assert answer.status_code == 200, answer.text
        return [row["number"] - first + 1 for row in answer.json()["incidents"]]

    # Les plus urgents d'abord ; à égalité, le plus grave.
    assert await listed() == [2, 3, 1]
    assert await listed(sort="number", order="asc") == [1, 2, 3]
    assert await listed(sort="last_alert_at") == [2, 3, 1]
    assert await listed(sort="priority", order="asc") == [1, 3, 2]
    # Sans analyste : toujours en dernier, dans un sens comme dans l'autre.
    assert (await listed(sort="assignee", order="asc"))[0] == 1
    assert (await listed(sort="assignee", order="desc"))[0] == 1
    assert await listed(severity="critical") == [2]
    assert await listed(priority="P1") == [2, 3]
    assert await listed(assignee=me) == [1]
    assert await listed(assignee="-") == [2, 3]
    assert await listed(text="ACCUEIL") == await listed(text=str(second)) == [2]
    # Un caractère qui a un sens dans une recherche SQL n'est qu'un caractère.
    assert await listed(text="agent_") == [3]
    assert await listed(text="9" * 40) == []
    for wrong in ({"sort": "title; --"}, {"text": "%"}, {"order": "x"}, {"inconnu": "1"}):
        assert (await analyst.get("/api/incidents", **wrong)).status_code == 422


async def test_alerts_are_sorted_and_searched(bench: Bench, sign_in: SignIn) -> None:
    await receive(
        bench,
        grave(user_id="camille.aubert", attack_types="unauthorized_tool", event_count="3"),
        grave("MCP-007", agent="agent-accueil", at=START + 60, tools="read_sensitive_file"),
        grave("MCP-008", agent="agent-achats", at=START - 60, event_count="9"),
    )
    viewer = await sign_in(Role.VIEWER)

    async def rules(**wanted: Any) -> str:
        answer = await viewer.get("/api/alerts", period="all", **wanted)
        assert answer.status_code == 200, answer.text
        return "".join(row["rule_id"][-1] for row in answer.json()["alerts"])

    assert await rules() == "728"
    assert await rules(order="asc") == "827"
    assert await rules(sort="severity") == "728"
    assert await rules(sort="rule", order="asc") == "278"
    assert (await rules(sort="event_count"))[0] == "8"
    # Celle qu'aucun incident ne suit d'abord.
    assert (await rules(sort="status"))[0] == "8"
    assert await rules(user="camille.aubert") == await rules(attack="unauthorized_tool") == "2"
    assert await rules(text="sensitive_file") == "7"
    assert await rules(text="repeated policy") == "8"
    found = (await viewer.get("/api/alerts", period="all")).json()
    assert found["attacks"] == ["unauthorized_tool"]
    for wrong in ({"sort": "splunk_sid"}, {"text": '"'}, {"order": "up"}):
        assert (await viewer.get("/api/alerts", **wrong)).status_code == 422


async def test_bars_of_alerts_add_up_to_the_totals(bench: Bench, sign_in: SignIn) -> None:
    now = int(datetime.now(UTC).timestamp())
    ages = (120, 180, 5 * 3600, 30 * 3600, 20 * 86400)
    await receive(bench, *[grave(agent=f"agent-{age}", at=now - age) for age in ages])
    viewer = await sign_in(Role.VIEWER)
    for period, bars, expected in (("24h", 25, 3), ("7d", 29, 4), ("30d", 31, 5)):
        shown = (await viewer.get("/api/alerts/timeline", period=period)).json()
        overview = (await viewer.get("/api/overview", period=period)).json()
        assert sum(bar["high"] for bar in shown) == overview["alerts"]["high"] == expected
        assert len(shown) in {bars - 1, bars}
        moments = [datetime.fromisoformat(bar["time"]) for bar in shown]
        steps = {after - before for before, after in itertools.pairwise(moments)}
        assert len(steps) == 1


# --- État des services ---


async def states(browser: Browser) -> dict[str, tuple[str, str | None]]:
    rows = (await browser.get("/api/monitoring/services")).json()
    return {row["name"]: (row["state"], row["detail"]) for row in rows}


async def beat(bench: Bench, component: str, age: str) -> None:
    await change(
        bench,
        "INSERT INTO sentinel.event_outbox (event_id, payload, recorded_at) VALUES"
        " (gen_random_uuid(), jsonb_build_object('event_type', 'mcp_heartbeat',"
        " 'source_component', CAST(:component AS text)), now() - CAST(:age AS text)::interval)",
        component=component,
        age=age,
    )


async def test_state_of_each_service_comes_from_its_own_signs(
    bench: Bench, sign_in: SignIn, neighbours: Neighbours
) -> None:
    viewer = await sign_in(Role.VIEWER)
    await beat(bench, "mcp_gateway", "1 minute")
    await beat(bench, "alert_receiver", "2 minutes")
    await change(bench, "UPDATE sentinel.delivery_status SET state = 'delivering'")
    assert {name for name, (state, _) in (await states(viewer)).items() if state != "up"} == set()
    # Trois battements manqués, une passerelle qui refuse tout, un envoi qui n'avance plus.
    await change(bench, "TRUNCATE sentinel.event_outbox")
    await beat(bench, "alert_receiver", "16 minutes")
    neighbours.gateway = {"tools": True, "policy": False, "database": True}
    neighbours.splunk_is_up = False
    seen = await states(viewer)
    assert seen["alert_receiver"] == ("down", "ne donne plus signe de vie")
    assert seen["shipper"] == ("down", "des événements attendent sans être envoyés")
    assert seen["mcp_gateway"] == (
        "degraded",
        "refuse tout appel : règles d'accès non approuvées ou illisibles",
    )
    assert (seen["splunk_search"][0], seen["splunk_hec"][0]) == ("down", "down")
    assert (seen["opa"], seen["database"]) == (("up", None), ("up", None))
    neighbours.gateway = None
    await change(
        bench,
        "UPDATE sentinel.delivery_status SET state = 'suspended', detail = 'jeton HEC refusé'",
    )
    seen = await states(viewer)
    assert seen["mcp_gateway"] == ("down", "ne répond pas")
    assert seen["shipper"] == ("degraded", "jeton HEC refusé")


async def test_splunk_says_when_each_rule_last_ran(sign_in: SignIn, neighbours: Neighbours) -> None:
    def job(label: str, minute: int, **more: Any) -> dict[str, Any]:
        content = {"label": label, "isDone": True, "dispatchState": "DONE", "runDuration": 0.42}
        return {"published": f"2026-12-26T19:{minute}:01.000+00:00", "content": content | more}

    neighbours.runs = [
        job("MCP-002 Unauthorized Tool Execution", 50),
        job("MCP-002 Unauthorized Tool Execution", 52, resultCount=3),
        job("MCP-002 Unauthorized Tool Execution", 53, isDone=False),
        job("MCP-007 Data Exfiltration", 51, dispatchState="FAILED"),
        job("Licence Splunk à 70 %", 59),
        {"published": "2026-12-26T19:58:00+00:00", "content": {}},
    ]
    shown = (await (await sign_in(Role.VIEWER)).get("/api/splunk/runs")).json()
    assert shown["last_run"] == "2026-12-26T19:52:01Z"
    assert shown["rules"]["MCP-002"] == {
        "ran_at": "2026-12-26T19:52:01Z",
        "seconds": 0.4,
        "failed": False,
        "results": 3,
    }
    assert shown["rules"]["MCP-007"]["failed"] is True


async def test_last_events_refused_by_splunk_are_named_not_shown(
    bench: Bench, sign_in: SignIn
) -> None:
    await receive(bench, grave())
    await change(
        bench,
        "UPDATE sentinel.event_outbox SET rejected_at = now(), rejection = 'HTTP 400 : code 6'"
        " WHERE payload ->> 'event_type' = 'mcp_alert_received'",
    )
    shown = (await (await sign_in(Role.VIEWER)).get("/api/splunk/rejections")).json()
    (row,) = shown["rejections"]
    assert (shown["total"], row["event_type"], row["rejection"]) == (
        1,
        "mcp_alert_received",
        "HTTP 400 : code 6",
    )
    assert "agent-rh" not in str(shown)


# --- Enquête et comportement, lus dans Splunk ---


async def test_calls_behind_an_incident_come_from_its_sessions(
    bench: Bench, sign_in: SignIn, neighbours: Neighbours
) -> None:
    session, event = str(uuid4()), str(uuid4())
    await receive(bench, grave(session_id=session, event_ids=event))
    (number,) = await numbers(bench)
    neighbours.answers["sort 0 - _time"] = [
        {"total": "521", "event_id": event, "decision": "deny", "risk_score": "40"},
        {"total": "521", "event_id": str(uuid4()), "decision": "allow", "risk_score": ""},
    ]
    neighbours.answers["stats count as calls"] = [link(resource="public/guide.md"), link()]
    shown = (await (await sign_in(Role.VIEWER)).get(f"/api/incidents/{number}/calls")).json()
    assert (shown["total"], shown["limit"], len(shown["calls"])) == (521, 500, 2)
    assert [call["risk_score"] for call in shown["calls"]] == [40, None]
    # Un appel sans ressource reste dans le compte, sans nom inventé.
    assert [row["resource"] for row in shown["links"]] == ["public/guide.md", None]
    assert (shown["links"][0]["calls"], shown["links_total"]) == (12, 2)
    assert len(neighbours.searches) == 2
    for search in neighbours.searches:
        assert f'session_id IN ("{session}") OR event_id IN ("{event}")' in search["search"]
        # Une heure de part et d'autre des alertes.
        assert int(search["earliest_time"]) == START - 3600
        assert int(search["latest_time"]) == START + 60 + 3600


def link(**changed: str) -> dict[str, str]:
    """Une ligne telle que Splunk la rend : des textes, et un tiret pour ce qui manque."""
    names = {"agent_id": "agent-rh", "tool_name": "read_public_file", "resource": "-"}
    counts = {"calls": "12", "sessions": "3", "risk": "40", "total": "2"}
    return names | {"decision": "deny"} | counts | changed


async def test_an_incident_without_any_call_asks_nothing_to_splunk(
    bench: Bench, sign_in: SignIn, neighbours: Neighbours
) -> None:
    await receive(bench, grave(session_id=[], event_ids=[]))
    (number,) = await numbers(bench)
    shown = (await (await sign_in(Role.VIEWER)).get(f"/api/incidents/{number}/calls")).json()
    assert shown == {"calls": [], "total": 0, "limit": 500, "links": [], "links_total": 0}
    assert neighbours.searches == []


async def test_investigation_joins_calls_links_and_alerts(
    bench: Bench, sign_in: SignIn, neighbours: Neighbours
) -> None:
    now, session = int(datetime.now(UTC).timestamp()), str(uuid4())
    await receive(
        bench,
        grave(at=now - 600, session_id=session, tools="read_public_file", user_id="noor"),
        grave("MCP-007", agent="agent-accueil", at=now - 500),
        grave("MCP-008", at=now - 5 * 86400),
    )
    neighbours.answers["stats count as calls"] = [link()]
    viewer = await sign_in(Role.VIEWER)

    async def rules(**wanted: str) -> list[str]:
        answer = await viewer.get("/api/investigation", **wanted)
        assert answer.status_code == 200, answer.text
        assert answer.json()["alerts_total"] == len(answer.json()["alerts"])
        return [row["rule_id"] for row in answer.json()["alerts"]]

    assert await rules() == ["MCP-007", "MCP-002"]
    assert await rules(agent="agent-rh", period="30d") == ["MCP-002", "MCP-008"]
    assert await rules(user="noor") == await rules(session=session) == ["MCP-002"]
    neighbours.searches.clear()
    assert await rules(agent="agent-rh", tool="read_public_file", period="7d") == ["MCP-002"]
    for search in neighbours.searches:
        assert '`mcp_scope` agent_id="agent-rh" tool_name="read_public_file" |' in search["search"]
        assert (search["earliest_time"], search["latest_time"]) == ("-7d", "now")
    shown = (await viewer.get("/api/investigation")).json()
    assert shown["links"][0]["agent_id"] == "agent-rh"
    assert "splunk_sid" not in shown["alerts"][0]
    # Un filtre ne peut ni sortir de ses guillemets, ni passer pour un autre.
    for wrong in ({"agent": 'x" | delete'}, {"session": "x"}, {"period": "all"}, {"spl": "x"}):
        assert (await viewer.get("/api/investigation", **wrong)).status_code == 422


async def test_attacks_over_time_count_every_alert(bench: Bench, sign_in: SignIn) -> None:
    now = int(datetime.now(UTC).timestamp())
    await receive(
        bench,
        grave(at=now - 120, attack_types=["prompt_injection", "unauthorized_tool"]),
        grave(agent="agent-accueil", at=now - 5 * 3600, attack_types="prompt_injection"),
        grave(agent="agent-achats", at=now - 6 * 3600, attack_types=[]),
        grave(agent="agent-ancien", at=now - 40 * 3600, attack_types="prompt_injection"),
    )
    viewer = await sign_in(Role.VIEWER)
    shown = (await viewer.get("/api/alerts/attacks", period="24h")).json()
    totals = {row["attack"]: sum(row["counts"]) for row in shown["attacks"]}
    # Deux types dans une alerte : deux lignes. Aucun type : une ligne à part, pas un oubli.
    assert totals == {"prompt_injection": 2, None: 1, "unauthorized_tool": 1}
    assert next(iter(totals)) == "prompt_injection"
    bars = (await viewer.get("/api/alerts/timeline", period="24h")).json()
    assert shown["times"] == [bar["time"] for bar in bars]
    assert {len(row["counts"]) for row in shown["attacks"]} == {len(shown["times"])}


async def test_an_alert_counts_once_in_each_tactic(bench: Bench, sign_in: SignIn) -> None:
    await receive(
        bench,
        grave(atlas_techniques=["AML.T0051", "AML.T0051.000"]),
        grave(agent="agent-accueil", atlas_techniques="AML.T0051"),
        grave(agent="agent-achats", atlas_techniques=""),
    )
    shown = (await (await sign_in(Role.VIEWER)).get("/api/threats", period="all")).json()
    assert [row["name"] for row in shown["tactics"]] == list(TACTICS)
    seen = {row["name"]: row for row in shown["tactics"] if row["alerts"]}
    assert seen
    for row in seen.values():
        # Deux techniques de la même tactique dans une alerte : elle ne compte qu'une fois.
        assert row["alerts"] == 2
        assert row["techniques"] == ["AML.T0051", "AML.T0051.000"]
        assert row["known"] >= len(row["techniques"])


async def test_behaviour_is_filtered_by_agent_and_tool(
    sign_in: SignIn, neighbours: Neighbours
) -> None:
    neighbours.answers["timechart"] = [
        {"_time": "2026-12-26T19:00:00Z", "allow": "4", "deny": "1", "risk": "60", "latency": "7.3"}
    ]
    viewer = await sign_in(Role.VIEWER)
    wanted = {"period": "7d", "agent": "agent-rh", "tool": "read_public_file"}
    (bar,) = (await viewer.get("/api/monitoring/history", **wanted)).json()
    assert (bar["allow"], bar["deny"], bar["require_approval"]) == (4, 1, 0)
    assert (bar["risk"], bar["latency"]) == (60, 7.3)
    (search,) = neighbours.searches
    assert 'search agent_id="agent-rh" tool_name="read_public_file"' in search["search"]
    refused = await viewer.get("/api/monitoring/history", agent='x" | delete')
    assert refused.status_code == 422


# --- Essai d'une règle ---


async def test_trial_gives_the_opinion_of_the_rules_and_does_nothing(
    bench: Bench, sign_in: SignIn
) -> None:
    admin = await sign_in(Role.ADMIN)
    name = (await admin.get("/api/session")).json()["name"]
    asked = {"agent": "agent-accueil", "user": "alix.vauquelin", "tool": "read_public_file"}

    async def advice(**changed: Any) -> tuple[str, str]:
        answer = await admin.post("/api/policies/trial", **asked | changed)
        assert answer.status_code == 200, answer.text
        return answer.json()["decision"], answer.json()["reason"]

    assert await advice(target="guide.md") == ("allow", "permitted")
    assert await advice(agent="agent-inconnu", target="guide.md") == ("deny", "unknown_agent")
    assert await advice(user="inconnue", target="guide.md") == ("deny", "unknown_user")
    assert await advice(tool="outil_inconnu") == ("deny", "tool_not_in_catalog")
    assert await advice(target="../secret") == ("deny", "unsafe_resource_name")
    assert await advice(target="mon guide.md") == ("deny", "invalid_resource_name")
    # Sans droit sur l'outil, le nom du document n'est pas jugé.
    assert await advice(tool="execute_mock_action", target="../x") == ("deny", "tool_not_permitted")
    whole = (await admin.post("/api/policies/trial", **asked, target="guide.md")).json()
    assert (whole["resource"], whole["operation"]) == ("public/guide.md", "read")
    assert (whole["approved"], whole["quarantined"]) == (False, False)
    # Rien n'a été demandé à la passerelle, et chaque essai est signé.
    traces = [e for e in await bench.journal() if e["event_type"] == "mcp_policy_tried"]
    assert len(traces) == 8
    assert {trace["operator"] for trace in traces} == {name}
    assert traces[0]["trial"]["decision"] == "allow"
    assert not {"agent_id", "tool_name", "decision"} & set(traces[0])
    assert await bench.rows("SELECT 1 FROM sentinel.approvals") == []


async def test_trials_cannot_flood_the_journal(bench: Bench, sign_in: SignIn) -> None:
    admin = await sign_in(Role.ADMIN)
    asked = {"agent": "a", "user": "b", "tool": "c"}
    codes = [(await admin.post("/api/policies/trial", **asked)).status_code for _ in range(32)]
    assert codes == [200] * 30 + [429] * 2


# --- Comptes ---


async def test_admin_reads_accounts_and_sessions_without_any_secret(
    bench: Bench, app: FastAPI, sign_in: SignIn
) -> None:
    admin, viewer = await sign_in(Role.ADMIN), await sign_in(Role.VIEWER)
    await account(bench, "sam", Role.ANALYST)
    await users(bench, "disable", "sam", "--by", "essai")
    assert (await viewer.get("/api/administration")).status_code == 403
    answer = await admin.get("/api/administration")
    shown = answer.json()
    assert len(shown["accounts"]) == 3
    (sam,) = [row for row in shown["accounts"] if row["name"] == "sam"]
    assert sam["disabled_at"]
    assert sam["created_by"] == "essai"
    assert [row["current"] for row in shown["sessions"]].count(True) == 1
    assert len(shown["sessions"]) == 2
    for secret in ("hash", "scrypt", admin.http.cookies[COOKIE]):
        assert secret not in answer.text


# --- Annonces en direct, avec un vrai serveur et un vrai flux ---


type Watch = Callable[[Browser], Any]


@pytest.fixture
async def watch(app: FastAPI, monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[Watch]:
    """Ouvre le flux par un vrai serveur : la liaison en mémoire des autres tests n'en rend pas."""
    monkeypatch.setattr(stream, "CHECK_SECONDS", 0.3)
    monkeypatch.setattr(changes, "RETRY_SECONDS", 0.1)
    door = socket.create_server(("127.0.0.1", 0))
    server = uvicorn.Server(uvicorn.Config(app, lifespan="off", log_level="warning"))
    task = asyncio.create_task(server.serve([door]))
    address = f"http://127.0.0.1:{door.getsockname()[1]}"

    @asynccontextmanager
    async def opened(browser: Browser) -> AsyncIterator["Stream"]:
        cookie = f"{COOKIE}={browser.http.cookies[COOKIE]}"
        headers = {"Accept": "text/event-stream", "Cookie": cookie, "Host": "testserver"}
        async with (
            httpx2.AsyncClient(base_url=address, headers=headers, timeout=10) as client,
            client.stream("GET", "/api/stream") as answer,
        ):
            yield Stream(answer)

    yield opened
    server.should_exit = True
    await asyncio.wait_for(task, 10)


class Stream:
    def __init__(self, answer: httpx2.Response) -> None:
        self.code = answer.status_code
        self.headers = answer.headers
        self.received = ""
        self._lines = answer.aiter_lines()

    async def next(self) -> tuple[str, Any]:
        """Prochaine annonce, sans les commentaires qui gardent la liaison ouverte."""
        kind, data = "", None
        async with asyncio.timeout(10):
            async for line in self._lines:
                self.received += line + "\n"
                name, _, value = line.partition(": ")
                if name == "event":
                    kind = value
                elif name == "data":
                    data = json.loads(value)
                elif not line and kind:
                    assert data is not None, "un navigateur ignore un événement sans contenu"
                    return kind, data
        return "fin", None

    async def names(self, awaited: str) -> set[str]:
        """Noms annoncés jusqu'à celui qu'on attend."""
        found: set[str] = set()
        while awaited not in found:
            kind, data = await self.next()
            assert kind == "change", kind
            found |= set(data)
        return found


async def test_each_change_is_announced_by_its_name_only(
    bench: Bench, sign_in: SignIn, watch: Watch
) -> None:
    viewer, analyst = await sign_in(Role.VIEWER), await sign_in(Role.ANALYST)
    async with watch(viewer) as flow:
        assert flow.code == 200
        assert flow.headers["content-type"].startswith("text/event-stream")
        assert flow.headers["cache-control"] == "no-store"
        assert (await flow.next())[0] == "ready"
        await receive(bench, grave())
        (number,) = await numbers(bench)
        incident = f"incident:{number}"
        assert await flow.names(incident) <= {
            "everything",
            "alerts",
            "incidents",
            incident,
            "notifications",
        }
        # Un geste de la console, un geste en ligne de commande, un jeton créé.
        await analyst.post(f"/api/incidents/{number}/take")
        assert "incidents" in await flow.names(incident)
        await desk(bench, "note", str(number), "--by", "essai", "--text", "Vu")
        await flow.names(incident)
        await token_for(bench, "agent-rh")
        await flow.names("tokens")
        # Un autre rôle de la base peut écrire sur ce canal : seuls les noms prévus passent.
        await change(bench, "SELECT pg_notify('sentinel_changes', '<script>')")
        await change(bench, "UPDATE sentinel.delivery_status SET last_delivery_at = now()")
        await change(bench, "UPDATE sentinel.delivery_status SET state = 'retrying'")
        assert await flow.names("delivery") == {"delivery"}
        for content in ("agent-rh", "Vu", "script", "Unauthorized"):
            assert content not in flow.received


async def test_stream_ends_with_the_session_and_never_extends_it(
    bench: Bench, sign_in: SignIn, watch: Watch
) -> None:
    leaving, disabled, idle = [await sign_in(Role.VIEWER) for _ in range(3)]
    name = (await disabled.get("/api/session")).json()["name"]

    async def end(browser: Browser, gesture: Awaitable[Any]) -> None:
        async with watch(browser) as flow:
            assert (await flow.next())[0] == "ready"
            await gesture
            kinds = {(await flow.next())[0] for _ in range(4)}
            assert "closed" in kinds
            assert "fin" in kinds
        async with watch(browser) as again:
            assert again.code == 401

    async def forgotten() -> None:
        # Un flux ouvert n'est pas un geste : la session vieillit comme sans lui.
        await change(
            bench,
            "UPDATE sentinel.console_sessions SET last_seen_at = now() - interval '31 minutes'",
        )

    token = leaving.http.cookies[COOKIE]
    async with watch(leaving) as flow:
        await flow.next()
        assert (await leaving.http.delete("/api/session")).status_code == 204
        while (seen := (await flow.next())[0]) != "closed":
            assert seen == "change"
    leaving.http.cookies.set(COOKIE, token, domain="testserver.local", path="/api")
    async with watch(leaving) as again:
        assert again.code == 401
    await end(disabled, users(bench, "disable", name, "--by", "essai"))
    await end(idle, forgotten())


async def test_streams_are_counted_for_each_person(
    app: FastAPI, sign_in: SignIn, watch: Watch
) -> None:
    viewer, other = await sign_in(Role.VIEWER), await sign_in(Role.VIEWER)
    # Une demande ordinaire ne reste pas suspendue à un flux sans fin.
    assert (await viewer.get("/api/stream")).status_code == 406
    async with watch(viewer), watch(viewer), watch(viewer):
        async with watch(viewer) as fourth:
            assert fourth.code == 200
            async with watch(viewer) as fifth:
                assert fifth.code == 429
            async with watch(other) as another:
                assert another.code == 200
        # La fenêtre fermée rend sa place aussitôt.
        await until(lambda: max(app.state.streams.values()) == 3)
        async with watch(viewer) as again:
            assert again.code == 200
    await until(lambda: not app.state.streams)


async def test_a_cut_from_the_database_asks_to_read_everything_again(
    bench: Bench, sign_in: SignIn, watch: Watch, as_console: AsyncEngine
) -> None:
    viewer = await sign_in(Role.VIEWER)
    async with watch(viewer) as flow:
        await flow.next()
        await receive(bench, grave())
        await flow.names("incidents")
        cut = (
            "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity"
            " WHERE usename = current_user AND pid <> pg_backend_pid()"
        )
        async with as_console.connect() as connection:
            assert await connection.scalar(text(cut))
        await flow.names("everything")
        await receive(bench, grave(agent="agent-accueil"))
        await flow.names("incidents")
