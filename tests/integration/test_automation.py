"""Automatisation : elle prévient et propose, un humain approuve, et l'action part alors seulement.

PostgreSQL est réel, avec le vrai rôle du récepteur d'alertes, que l'automatisation partage.
"""

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, IntegrityError

from backend.gateway import tokens
from backend.gateway.admin import _parser
from backend.integrations.atlas.catalogue import Catalogue
from backend.services import incident_desk, responses
from backend.services.automation import Automation, load_workflows
from backend.services.incidents import IncidentError
from tests.integration import test_alerts
from tests.integration.test_alerts import Bench
from tests.integration.test_incidents import desk, gestures, grave, numbers, receive

database = test_alerts.database
bench = test_alerts.bench

WORKFLOWS, _ = load_workflows()


def robot(bench: Bench) -> Automation:
    return Automation(bench.engine, "test", WORKFLOWS, Catalogue.load())


async def answer(bench: Bench, *arguments: str) -> str:
    options = _parser().parse_args(["responses", *arguments])
    return await incident_desk.answer(options, bench.owner, "test")


async def inbox(bench: Bench, *arguments: str) -> str:
    options = _parser().parse_args(["notifications", *arguments])
    return await incident_desk.inbox(options, bench.owner)


async def token_for(bench: Bench, agent: str) -> str:
    async with bench.owner.begin() as connection:
        token, _ = await tokens.issue(
            connection, agent, "camille.aubert", "essai", "http://gateway", timedelta(hours=1)
        )
    return token


async def is_valid(bench: Bench, token: str) -> bool:
    return isinstance(await tokens.verify(bench.owner, token, "http://gateway"), tokens.Identity)


async def test_new_incident_gets_its_context_and_one_message(bench: Bench) -> None:
    await receive(bench, grave(agent="agent-accueil", resources="sensitive/salaires.csv"))
    await receive(bench, grave(resources="sensitive/salaires.csv", atlas_techniques=["AML.T0053"]))
    assert await robot(bench).play() == 2
    second = (await numbers(bench))[1]
    enriched, notified = [
        e for e in await gestures(bench) if e["source_component"] == "automation"
    ][2:]
    assert enriched["incident"]["workflow"] == "nouvel-incident"
    assert "(même ressource, nouveau)" in enriched["reason"]
    assert "AML.T0053 AI Agent Tool Invocation" in enriched["reason"]
    assert "ne prouve pas une compromission" in enriched["reason"]
    assert notified["incident"]["action"] == "notified"
    messages = await inbox(bench)
    assert f"Incident {second}, gravité haute : Unauthorized Tool Execution : agent-rh" in messages
    # Ni répétition, ni scénario rejoué.
    assert await robot(bench).play() == 0
    assert messages == await inbox(bench, "--read", "--by", "Alix")
    assert await inbox(bench) == "Aucun message.\n"


async def test_nothing_is_done_until_a_human_approves(bench: Bench) -> None:
    attacker, neighbour = (
        await token_for(bench, "agent-rh"),
        await token_for(bench, "agent-accueil"),
    )
    await receive(bench, grave("MCP-007"))
    await robot(bench).play()
    (row,) = await bench.rows("SELECT number, decision, target FROM sentinel.response_actions")
    number, decision, target = row
    assert (decision, target) == (None, "agent-rh")
    assert "attend un accord" in await answer(bench, "list")
    assert await is_valid(bench, attacker)
    # Un seul message pour l'incident et pour sa réponse.
    assert (await inbox(bench)).count("Incident") == 1
    assert "Une réponse attend votre accord" in await inbox(bench)

    done = await answer(bench, "approve", str(number), "--by", "Alix", "--reason", "Fuite avérée")
    assert "1 jeton(s) révoqué(s)" in done
    assert not await is_valid(bench, attacker)
    assert await is_valid(bench, neighbour)
    event = (await gestures(bench))[-1]
    assert (event["incident"]["action"], event["incident"]["author"]) == ("executed", "Alix")
    assert event["incident"]["response"] == {
        "number": number,
        "kind": "revoke_tokens",
        "target": "agent-rh",
        "status": "executed",
    }
    revoked = [e for e in await bench.journal() if e["event_type"] == "mcp_token_revoked"]
    assert [(e["agent_id"], e["operator"]) for e in revoked] == [("agent-rh", "Alix")]
    with pytest.raises(IncidentError, match="déjà été traitée"):
        await answer(bench, "approve", str(number), "--by", "Alix", "--reason", "encore")
    shown = await desk(bench, "show", str((await numbers(bench))[0]))
    assert "révoquer les jetons de l'agent agent-rh, 1 jeton(s) révoqué(s)" in shown


async def test_refused_response_changes_nothing(bench: Bench) -> None:
    token = await token_for(bench, "agent-rh")
    await receive(bench, grave("MCP-007"))
    await robot(bench).play()
    ((number,),) = await bench.rows("SELECT number FROM sentinel.response_actions")
    await answer(bench, "refuse", str(number), "--by", "Alix", "--reason", "Essai prévu")
    assert await is_valid(bench, token)
    assert (await gestures(bench))[-1]["incident"]["action"] == "declined"
    assert "refusée" in await answer(bench, "list", "--done")
    assert await answer(bench, "list") == "Aucune réponse.\n"
    for refused in (str(number), "999999999"):
        with pytest.raises(IncidentError):
            await answer(bench, "approve", refused, "--by", "Alix", "--reason", "x")


async def test_response_of_a_closed_incident_cannot_be_approved(bench: Bench) -> None:
    token = await token_for(bench, "agent-rh")
    await receive(bench, grave("MCP-007"))
    await robot(bench).play()
    ((number,),) = await bench.rows("SELECT number FROM sentinel.response_actions")
    (incident,) = map(str, await numbers(bench))
    await desk(
        bench, "close", incident, "--by", "Alix", "--verdict", "exercise", "--summary", "Essai"
    )
    assert await answer(bench, "list") == "Aucune réponse.\n"
    with pytest.raises(IncidentError, match="est clos"):
        await answer(bench, "approve", str(number), "--by", "Alix", "--reason", "trop tard")
    assert await is_valid(bench, token)


async def test_forgotten_incident_is_recalled_once(bench: Bench) -> None:
    await receive(bench, grave())
    await robot(bench).play()
    later = datetime.now(UTC) + timedelta(minutes=31)
    assert await robot(bench).play(later) == 1
    assert await robot(bench).play(later) == 0
    assert "Personne n'a pris cet incident en charge" in await inbox(bench)


async def test_two_robots_do_not_play_a_workflow_twice(bench: Bench) -> None:
    await receive(bench, grave("MCP-007"))
    await asyncio.gather(*(robot(bench).play() for _ in range(4)))
    counts = await bench.rows(
        "SELECT (SELECT count(*) FROM sentinel.notifications),"
        " (SELECT count(*) FROM sentinel.response_actions),"
        " (SELECT count(*) FROM sentinel.workflow_runs WHERE status = 'completed')"
    )
    assert counts == [(1, 1, 2)]


async def test_failure_leaves_nothing_half_done_then_is_reported(
    bench: Bench, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def broken(*_: Any, **__: Any) -> None:
        raise ValueError("panne simulée")

    await receive(bench, grave("MCP-007"))
    before = len(await gestures(bench))
    monkeypatch.setattr(responses, "propose", broken)
    machine = robot(bench)
    for _ in range(2):
        assert await machine.play() == 0
    # Le contexte, écrit avant la panne, a été annulé avec elle.
    assert len(await gestures(bench)) == before
    assert await inbox(bench) == "Aucun message.\n"
    await machine.play()
    assert "à traiter à la main" in await inbox(bench)
    (failure,) = [e for e in await bench.journal() if e["event_type"] == "mcp_workflow_failed"]
    assert (failure["severity"], failure["source_component"]) == ("high", "automation")
    assert "panne simulée" not in str(failure)
    await machine.play()
    assert (await inbox(bench)).count("à traiter à la main") == 1


async def test_unreadable_workflow_is_reported_to_splunk(bench: Bench) -> None:
    await robot(bench).report_unreadable(["abime"])
    (event,) = [e for e in await bench.journal() if e["event_type"] == "mcp_workflow_failed"]
    assert event["reason"] == "Scénario illisible : abime"


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE sentinel.response_actions SET decision = 'approved'",
        "INSERT INTO sentinel.response_actions (response_id, incident_id, workflow, kind, target,"
        " reason, decision) VALUES (gen_random_uuid(), gen_random_uuid(), 'w', 'revoke_tokens',"
        " 'a', 'r', 'approved')",
        "DELETE FROM sentinel.response_actions",
        "UPDATE sentinel.agent_tokens SET revoked_at = now()",
        "SELECT token_hash FROM sentinel.agent_tokens",
        "UPDATE sentinel.notifications SET read_at = now(), read_by = 'x'",
        "SELECT message FROM sentinel.notifications",
        "UPDATE sentinel.workflow_runs SET status = 'failed'",
    ],
)
async def test_automation_can_neither_approve_nor_act(bench: Bench, statement: str) -> None:
    with pytest.raises(DBAPIError, match="permission denied"):
        async with bench.engine.begin() as connection:
            await connection.execute(text(statement))


async def test_database_refuses_an_action_without_a_decision(bench: Bench) -> None:
    await receive(bench, grave("MCP-007"))
    await robot(bench).play()
    with pytest.raises(IntegrityError, match="executed_if_approved"):
        async with bench.owner.begin() as connection:
            await connection.execute(
                text("UPDATE sentinel.response_actions SET outcome = '1 jeton révoqué'")
            )
