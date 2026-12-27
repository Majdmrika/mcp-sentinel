"""Réponses proposées par l'automatisation, puis approuvées et exécutées par un humain.

L'accord et l'action se font dans la même transaction, avec le rôle propriétaire de la base. Le rôle
de l'automatisation ne peut ni écrire une décision, ni toucher à ce que l'action modifie.
"""

from enum import StrEnum
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import RowMapping, func, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncConnection

from backend.database.models import Incident, Notification, ResponseAction
from backend.gateway import tokens
from backend.gateway.events import EventType, SecurityEvent
from backend.gateway.journal import append
from backend.services.incidents import (
    Action,
    Author,
    IncidentError,
    Status,
    advance,
    without_secrets,
)
from backend.services.labels import RESPONSES
from backend.services.paging import Page, read_page

MAX_MESSAGES = 100


class Kind(StrEnum):
    """Actions possibles. Chacune agit sur un système : aucune ne part sans accord humain."""

    REVOKE_TOKENS = "revoke_tokens"


async def propose(
    connection: AsyncConnection,
    incident_id: UUID,
    kind: Kind,
    target: str,
    reason: str,
    workflow: str,
    author: Author,
) -> int | None:
    """Prépare une réponse. Rien si la même a déjà été proposée pour cet incident."""
    number = await connection.scalar(
        insert(ResponseAction)
        .values(
            response_id=uuid4(),
            incident_id=incident_id,
            workflow=workflow,
            kind=kind,
            target=target,
            reason=reason,
        )
        .on_conflict_do_nothing(constraint="uq_response_actions_once")
        .returning(ResponseAction.number)
    )
    if number is None:
        return None
    text = f"Réponse {number}, {RESPONSES[kind]} {target}, en attente d'un accord humain. {reason}"
    details = _details(number, kind, target, "waiting")
    await advance(
        connection, incident_id, Action.PROPOSED, author, text, workflow=workflow, response=details
    )
    return int(number)


def _details(number: int, kind: str, target: str, status: str) -> dict[str, Any]:
    return {"number": number, "kind": kind, "target": target, "status": status}


async def _waiting(connection: AsyncConnection, number: int) -> RowMapping:
    found = (
        (
            await connection.execute(
                select(ResponseAction, Incident.status, Incident.number.label("incident_number"))
                .join(Incident, Incident.incident_id == ResponseAction.incident_id)
                .where(ResponseAction.number == number)
                .with_for_update()
            )
        )
        .mappings()
        .one_or_none()
    )
    if found is None:
        raise IncidentError(f"réponse {number} inconnue")
    if found["decision"] is not None:
        raise IncidentError(f"la réponse {number} a déjà été traitée")
    if found["status"] == Status.CLOSED:
        raise IncidentError(f"l'incident {found['incident_number']} est clos : le rouvrir d'abord")
    return found


async def approve(connection: AsyncConnection, number: int, author: Author, reason: str) -> str:
    """Approuve la réponse et l'exécute. Rend ce qui a été fait."""
    response = await _waiting(connection, number)
    outcome = await _revoke_tokens(connection, response["target"], author)
    await _decide(connection, response, "approved", author, reason, outcome)
    return outcome


async def refuse(connection: AsyncConnection, number: int, author: Author, reason: str) -> None:
    await _decide(connection, await _waiting(connection, number), "refused", author, reason, None)


async def _decide(
    connection: AsyncConnection,
    response: RowMapping,
    decision: str,
    author: Author,
    reason: str,
    outcome: str | None,
) -> None:
    reason = without_secrets(reason)
    await connection.execute(
        update(ResponseAction)
        .where(ResponseAction.response_id == response["response_id"])
        .values(
            decision=decision,
            decided_at=func.now(),
            decided_by=author.name,
            decision_reason=reason,
            outcome=outcome,
        )
    )
    number, kind, target = response["number"], response["kind"], response["target"]
    text = f"Réponse {number}, {RESPONSES[kind]} {target} : " + (
        f"{outcome}. Motif : {reason}" if outcome else f"refusée. Motif : {reason}"
    )
    await advance(
        connection,
        response["incident_id"],
        Action.EXECUTED if outcome else Action.DECLINED,
        author,
        text,
        workflow=response["workflow"],
        response=_details(number, kind, target, "executed" if outcome else "refused"),
    )


async def _revoke_tokens(connection: AsyncConnection, agent_id: str, author: Author) -> str:
    revoked = await tokens.revoke(connection, agent_id)
    for token_id in revoked:
        await append(
            connection,
            SecurityEvent(
                event_type=EventType.TOKEN_REVOKED,
                source_component="gateway_admin",
                environment=author.environment,
                agent_id=agent_id,
                token_id=token_id,
                operator=author.name,
            ),
        )
    return f"{len(revoked)} jeton(s) révoqué(s)"


async def listing(connection: AsyncConnection, *, waiting: bool = True, number: int = 1) -> Page:
    """Réponses qui attendent un accord, ou les dernières traitées."""
    query = select(ResponseAction, Incident.number.label("incident_number"), Incident.title).join(
        Incident, Incident.incident_id == ResponseAction.incident_id
    )
    if waiting:
        query = query.where(
            ResponseAction.decision.is_(None), Incident.status != Status.CLOSED
        ).order_by(ResponseAction.number)
    else:
        query = query.where(ResponseAction.decision.is_not(None)).order_by(
            ResponseAction.decided_at.desc(), ResponseAction.number.desc()
        )
    return await read_page(connection, query, number)


# --- Messages à l'analyste ---


async def notifications(connection: AsyncConnection) -> Page:
    """Messages que personne n'a encore lus, les plus récents d'abord."""
    query = (
        select(Notification, Incident.number.label("incident_number"))
        .join(Incident, Incident.incident_id == Notification.incident_id)
        .where(Notification.read_at.is_(None))
        .order_by(Notification.notification_id.desc())
    )
    return await read_page(connection, query, size=MAX_MESSAGES)


async def mark_read(connection: AsyncConnection, reader: str, since: int, up_to: int) -> int:
    """Marque comme lus les messages affichés, du plus ancien au plus récent, et aucun autre."""
    done = await connection.execute(
        update(Notification)
        .where(Notification.read_at.is_(None), Notification.notification_id.between(since, up_to))
        .values(read_at=func.now(), read_by=reader)
    )
    return done.rowcount
