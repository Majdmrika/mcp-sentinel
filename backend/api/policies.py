"""Règles d'accès : ce qui est en service, qui l'a approuvé, et les décisions laissées à un humain.

Les règles elles-mêmes sont des fichiers du dépôt : ni la console ni OPA ne permettent de les
réécrire. Une version n'entre en service qu'une fois lue, puis approuvée par son empreinte.
"""

from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, HTTPException, Path, Request, status
from pydantic import BaseModel, ConfigDict, Field, SecretStr, StringConstraints

from backend.api import refusals
from backend.api.security import Admin, Analyst, Engine, Policies, Viewer, author
from backend.api.session import slow_down
from backend.gateway import approvals
from backend.gateway.events import EventType, SecurityEvent
from backend.gateway.journal import append
from backend.policy_engine import trials
from backend.services import accounts, governance
from backend.services.incidents import without_secrets

router = APIRouter(prefix="/api", tags=["policies"])

# Essais d'une règle, par personne et par minute : chacun laisse une ligne dans le journal.
MAX_TRIALS = 30
# Longueur des colonnes « reason » et « decision_reason ».
Reason = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]


class _Body(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: Reason


class PolicyApproval(_Body):
    # Empreinte complète, affichée à côté des règles : on n'approuve que ce qu'on a lu.
    fingerprint: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
    # Demandé à nouveau : une session laissée ouverte ne suffit pas à changer les règles.
    password: SecretStr


# Forme d'un nom d'agent, de personne ou d'outil dans les règles.
Name = Annotated[str, StringConstraints(strip_whitespace=True, pattern=r"^[\w.-]{1,64}$")]


class Trial(BaseModel):
    """Demande imaginée : qui voudrait utiliser quoi."""

    model_config = ConfigDict(extra="forbid")

    agent: Name
    user: Name
    tool: Name
    # Document visé, pour un outil qui en vise un.
    target: Annotated[str, StringConstraints(strip_whitespace=True, max_length=200)] | None = None


class ActionAnswer(_Body):
    answer: Literal["granted", "refused"]


@router.get("/policies")
async def current(
    request: Request, _: Viewer, engine: Engine, policies: Policies
) -> dict[str, Any]:
    """Règles en service, droits de chaque agent et outils connus."""
    rules = await policies.rules()
    async with engine.connect() as connection:
        state = await governance.policy_state(connection, rules)
        blocked = await governance.quarantines(connection)
    inventory = request.app.state.inventory
    last = state.last
    return {
        "fingerprint": rules.fingerprint,
        "policy_id": rules.policy_id,
        "approved": state.approved,
        "last_approval": {
            name: last[name] for name in ("policy_hash", "approved_at", "approved_by", "reason")
        }
        if last
        else None,
        "changes": state.changes,
        "content": {name: governance.printable(text) for name, text in rules.content.items()},
        "rights": rules.rights.model_dump(),
        "tools": {
            name: tool.model_dump() | {"target": tool.target}
            for name, tool in (inventory.tools.items() if inventory else ())
        },
        "quarantines": [dict(row) for row in blocked],
    }


@router.post("/policies/approve", status_code=status.HTTP_204_NO_CONTENT)
async def approve(
    request: Request, person: Admin, engine: Engine, policies: Policies, body: PolicyApproval
) -> None:
    """Approuve la version en service, désignée par l'empreinte de ce qui a été lu."""
    await slow_down(request, engine, person.name)
    async with engine.connect() as connection:
        attempt = await accounts.verify(connection, person.name, body.password.get_secret_value())
    if attempt.person is None:
        await refusals.record(request, refusals.PASSWORD, person.name)
        raise HTTPException(status.HTTP_403_FORBIDDEN, "mot de passe incorrect")
    await governance.approve_policy(
        engine,
        await policies.rules(),
        body.fingerprint,
        author(request, person),
        without_secrets(body.reason),
    )


@router.post("/policies/trial")
async def attempt(
    request: Request, person: Admin, engine: Engine, policies: Policies, body: Trial
) -> dict[str, Any]:
    """Avis des règles sur une demande imaginée. Aucun outil n'est appelé, aucun droit n'est donné.

    La passerelle vérifie en plus le contenu de l'appel, l'historique de la session et le quota.
    """
    if not request.app.state.attempts.accept(("essai", person.name), MAX_TRIALS):
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "trop d'essais : attendre un peu")
    async with engine.connect() as connection:
        blocked = {row["tool"] for row in await governance.quarantines(connection)}
        advice = await trials.advise(
            policies, request.app.state.inventory, body.agent, body.user, body.tool, body.target
        )
        approved = (await governance.policy_state(connection, advice.rules)).approved
    said = {
        "agent": body.agent,
        "user": body.user,
        "tool": body.tool,
        "resource": advice.resource,
        "decision": advice.decision,
        "reason": advice.reason,
    }
    event = SecurityEvent(
        event_type=EventType.POLICY_TRIED,
        source_component="console",
        environment=request.app.state.settings.environment,
        operator=person.name,
        policy_id=advice.rules.policy_id,
        trial={name: value for name, value in said.items() if value is not None},
    )
    async with engine.begin() as connection:
        await append(connection, event)
    return said | {
        "operation": advice.operation,
        "sensitivity": advice.sensitivity,
        "policy_id": advice.rules.policy_id,
        # Ce qui ferait tout de même refuser l'appel par la passerelle.
        "approved": approved,
        "quarantined": body.tool in blocked,
    }


@router.get("/approvals")
async def waiting(_: Viewer, engine: Engine) -> list[dict[str, Any]]:
    """Actions demandées par un agent, qui attendent un humain."""
    async with engine.connect() as connection:
        rows = await approvals.pending(connection)
    return [
        dict(row)
        | {
            "details": row["details"]
            | {"arguments": governance.printable(row["details"]["arguments"])}
        }
        for row in rows
    ]


@router.post("/approvals/{approval_id}", status_code=status.HTTP_204_NO_CONTENT)
async def answer(
    request: Request, person: Analyst, engine: Engine, approval_id: UUID, body: ActionAnswer
) -> None:
    """Autorise l'action, une seule fois, ou la refuse."""
    await governance.answer_approval(
        engine,
        approval_id,
        approvals.Answer(body.answer),
        author(request, person),
        without_secrets(body.reason),
    )


@router.post("/quarantines/{tool}/release", status_code=status.HTTP_204_NO_CONTENT)
async def release(
    request: Request,
    person: Admin,
    engine: Engine,
    tool: Annotated[str, Path(pattern=r"^[\w.-]{1,64}$")],
    body: _Body,
) -> None:
    """Lève la quarantaine d'un outil dont la définition a changé."""
    await governance.release_tool(
        engine, tool, author(request, person), without_secrets(body.reason)
    )
