"""Accords donnés par un humain : appels sensibles et versions des règles d'accès.

L'appel n'attend pas la réponse. La passerelle le refuse en donnant un numéro de demande ; un humain
répond ; l'agent refait exactement le même appel. Un accord sert une seule fois.
"""

from dataclasses import dataclass
from datetime import timedelta
from enum import StrEnum
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import ColumnElement, RowMapping, and_, func, insert, select, update
from sqlalchemy.ext.asyncio import AsyncConnection

from backend.database.models import Approval, PolicyApproval
from backend.security_engine.risk import APPROVAL_SCORE

REQUEST_LIFETIME = timedelta(minutes=30)
GRANT_LIFETIME = timedelta(minutes=15)
REFUSAL_LIFETIME = timedelta(hours=1)
# Au-delà, l'humain finirait par accepter sans lire.
MAX_PENDING_PER_AGENT = 10


class Answer(StrEnum):
    GRANTED = "granted"
    REFUSED = "refused"
    PENDING = "pending"
    TOO_MANY = "too_many"


@dataclass(frozen=True, slots=True)
class Demand:
    """Ce à quoi l'accord restera lié : un appel précis, sous des règles précises."""

    correlation_id: UUID
    agent_id: str
    user_id: str
    tool: str
    args_hash: str
    tool_definition_hash: str
    policy_hash: str
    resource: str | None
    reason: str
    risk_score: int
    # Montré à l'humain, jamais journalisé : arguments sans secret, détections.
    details: dict[str, Any]


@dataclass(frozen=True, slots=True)
class Outcome:
    answer: Answer
    approval_id: UUID | None = None
    decided_by: str | None = None
    # Vrai si cette demande vient d'être créée.
    created: bool = False


async def seek(connection: AsyncConnection, demand: Demand) -> Outcome:
    """Utilise l'accord existant, sinon rappelle la réponse donnée ou dépose une demande."""
    # Une demande à la fois par agent : deux appels simultanés ne partagent pas le même accord.
    await connection.execute(
        select(func.pg_advisory_xact_lock(func.hashtextextended(demand.agent_id, 1)))
    )
    open_requests = and_(Approval.used_at.is_(None), Approval.expires_at > func.now())
    same_call = and_(
        open_requests,
        Approval.agent_id == demand.agent_id,
        Approval.user_id == demand.user_id,
        Approval.tool == demand.tool,
        Approval.args_hash == demand.args_hash,
        Approval.tool_definition_hash == demand.tool_definition_hash,
        Approval.policy_hash == demand.policy_hash,
    )
    # L'humain a accepté le risque affiché, pas un risque apparu depuis.
    same_risk: ColumnElement[bool] = (
        Approval.risk_score >= demand.risk_score
        if demand.risk_score >= APPROVAL_SCORE
        else Approval.risk_score >= 0
    )

    async def known(*conditions: ColumnElement[bool]) -> UUID | None:
        return await connection.scalar(
            select(Approval.approval_id).where(same_call, *conditions).limit(1)
        )

    # Un refus l'emporte sur un accord donné plus tôt au même appel, jugé alors moins risqué.
    if refused := await known(Approval.decision == Answer.REFUSED):
        return Outcome(Answer.REFUSED, refused)
    granted = (
        select(Approval.approval_id)
        .where(same_call, same_risk, Approval.decision == Answer.GRANTED)
        .order_by(Approval.requested_at)
        .limit(1)
    )
    used = (
        await connection.execute(
            update(Approval)
            .where(Approval.approval_id == granted.scalar_subquery())
            .values(used_at=func.now())
            .returning(Approval.approval_id, Approval.decided_by)
        )
    ).one_or_none()
    if used is not None:
        return Outcome(Answer.GRANTED, used.approval_id, used.decided_by)
    if waiting := await known(same_risk, Approval.decision.is_(None)):
        return Outcome(Answer.PENDING, waiting)
    pending = await connection.scalar(
        select(func.count(Approval.approval_id)).where(
            open_requests, Approval.agent_id == demand.agent_id, Approval.decision.is_(None)
        )
    )
    if (pending or 0) >= MAX_PENDING_PER_AGENT:
        return Outcome(Answer.TOO_MANY)
    approval_id = uuid4()
    await connection.execute(
        insert(Approval)
        .values(
            approval_id=approval_id,
            correlation_id=demand.correlation_id,
            agent_id=demand.agent_id,
            user_id=demand.user_id,
            tool=demand.tool,
            args_hash=demand.args_hash,
            tool_definition_hash=demand.tool_definition_hash,
            policy_hash=demand.policy_hash,
            resource=demand.resource,
            reason=demand.reason,
            risk_score=demand.risk_score,
            details=demand.details,
            expires_at=func.now() + REQUEST_LIFETIME,
        )
        .inline()
    )
    return Outcome(Answer.PENDING, approval_id, created=True)


async def pending(connection: AsyncConnection) -> list[RowMapping]:
    """Demandes sans réponse, de la plus ancienne à la plus récente."""
    rows = await connection.execute(
        select(Approval.__table__)
        .where(Approval.decision.is_(None), Approval.expires_at > func.now())
        .order_by(Approval.requested_at)
    )
    return list(rows.mappings())


async def decide(
    connection: AsyncConnection, approval_id: UUID, answer: Answer, operator: str, reason: str
) -> RowMapping | None:
    """Enregistre la réponse. ``None`` si la demande n'existe pas, a expiré ou a déjà sa réponse."""
    lifetime = GRANT_LIFETIME if answer is Answer.GRANTED else REFUSAL_LIFETIME
    decided = await connection.execute(
        update(Approval)
        .where(
            Approval.approval_id == approval_id,
            Approval.decision.is_(None),
            Approval.expires_at > func.now(),
        )
        .values(
            decision=answer,
            decided_at=func.now(),
            decided_by=operator,
            decision_reason=reason,
            expires_at=func.now() + lifetime,
        )
        .returning(Approval.__table__)
    )
    row: RowMapping | None = decided.mappings().one_or_none()
    return row


async def approved_policy_hash(connection: AsyncConnection) -> str | None:
    """Empreinte de la dernière version des règles approuvée par un humain."""
    found: str | None = await connection.scalar(
        select(PolicyApproval.policy_hash).order_by(PolicyApproval.sequence.desc()).limit(1)
    )
    return found


async def approved_policy(connection: AsyncConnection) -> RowMapping | None:
    rows = await connection.execute(
        select(PolicyApproval.__table__).order_by(PolicyApproval.sequence.desc()).limit(1)
    )
    return rows.mappings().one_or_none()


async def approve_policy(
    connection: AsyncConnection,
    policy_hash: str,
    content: dict[str, str],
    operator: str,
    reason: str,
) -> None:
    await connection.execute(
        insert(PolicyApproval)
        .values(policy_hash=policy_hash, content=content, approved_by=operator, reason=reason)
        .inline()
    )
