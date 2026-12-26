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
from backend.services import accounts, governance
from backend.services.incidents import without_secrets

router = APIRouter(prefix="/api", tags=["policies"])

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
        "tools": inventory.model_dump()["tools"] if inventory else {},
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
