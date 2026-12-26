"""Écritures durables de la passerelle : événements, sessions, quarantaines."""

import statistics
from dataclasses import dataclass
from datetime import timedelta
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import Text, all_, case, cast, func, insert, or_, select, text, update
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.dialects.postgresql import insert as upsert
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from backend.database.models import AgentSession, OutboxEvent, ToolQuarantine
from backend.gateway import approvals
from backend.gateway.events import SecurityEvent
from backend.gateway.tokens import Identity
from backend.security_engine.findings import Reference, SessionHistory
from backend.security_engine.risk import APPROVAL_SCORE

SESSION_IDLE = timedelta(minutes=15)
SESSION_MAX_AGE = timedelta(hours=8)
REFERENCE_AGE = timedelta(days=30)
REFERENCE_SESSIONS = 100
MAX_LISTED = 50


@dataclass(frozen=True, slots=True)
class Session:
    session_id: UUID
    history: SessionHistory
    # Sessions passées du même agent, terminées et sans incident.
    reference: Reference | None = None


@dataclass(frozen=True, slots=True)
class Activity:
    """Ce qu'un événement ajoute à l'historique de sa session."""

    calls: int = 0
    violations: int = 0
    response_chars: int = 0
    risk_score: int = 0
    tool: str | None = None
    refused_target: str | None = None
    sensitive_resources: frozenset[str] = frozenset()
    exposed: bool = False


async def append(connection: AsyncConnection, *events: SecurityEvent) -> None:
    """Ajoute des événements dans la transaction en cours."""
    for event in events:
        await connection.execute(
            # inline : sans RETURNING, qui exigerait un droit de lecture sur le journal.
            insert(OutboxEvent)
            .values(
                event_id=event.event_id, payload=event.model_dump(mode="json", exclude_none=True)
            )
            .inline()
        )


class Journal:
    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine

    async def record(self, event: SecurityEvent, activity: Activity | None = None) -> None:
        """Rend la main une fois l'événement validé par PostgreSQL, sinon lève une erreur."""
        async with self._engine.begin() as connection:
            await append(connection, event)
            if activity is not None:
                await connection.execute(
                    update(AgentSession)
                    .where(AgentSession.session_id == event.session_id)
                    .values(_changes(activity))
                )

    async def session_for(self, identity: Identity) -> Session:
        """Session en cours de ce jeton, ou nouvelle session après une inactivité."""
        async with self._engine.begin() as connection:
            # Deux premiers appels simultanés ne doivent pas ouvrir deux sessions.
            await connection.execute(
                select(func.pg_advisory_xact_lock(func.hashtextextended(str(identity.token_id), 0)))
            )
            current = (
                select(AgentSession.session_id)
                .where(
                    AgentSession.token_id == identity.token_id,
                    AgentSession.last_seen_at > func.now() - SESSION_IDLE,
                    AgentSession.started_at > func.now() - SESSION_MAX_AGE,
                )
                .order_by(AgentSession.started_at.desc())
                .limit(1)
            )
            row = (
                await connection.execute(
                    update(AgentSession)
                    .where(AgentSession.session_id == current.scalar_subquery())
                    .values(last_seen_at=func.now())
                    .returning(AgentSession.__table__)
                )
            ).one_or_none()
            session_id = uuid4() if row is None else row.session_id
            if row is None:
                await connection.execute(
                    insert(AgentSession).values(
                        session_id=session_id,
                        token_id=identity.token_id,
                        agent_id=identity.agent_id,
                    )
                )
            reference = await _reference(connection, identity.agent_id, session_id)
        if row is None:
            return Session(session_id, SessionHistory(), reference)
        history = SessionHistory(
            calls=row.calls,
            violations=row.violations,
            refused_targets=frozenset(row.refused_targets),
            sensitive_resources=frozenset(row.sensitive_resources),
            response_chars=row.response_chars,
            exposed=row.exposed_at is not None,
        )
        return Session(session_id, history, reference)

    async def approved_policy_hash(self) -> str | None:
        async with self._engine.connect() as connection:
            return await approvals.approved_policy_hash(connection)

    async def seek_approval(
        self, demand: approvals.Demand, event: SecurityEvent
    ) -> approvals.Outcome:
        """Cherche l'accord d'un humain. L'événement n'est écrit que pour une nouvelle demande."""
        async with self._engine.begin() as connection:
            outcome = await approvals.seek(connection, demand)
            if outcome.created:
                await append(connection, event.with_fields(approval_id=outcome.approval_id))
            return outcome

    async def quarantine(
        self, approved_hash: str, observed_hash: str, event: SecurityEvent
    ) -> None:
        """Met un outil en quarantaine. Sans effet, et sans nouvel événement, s'il y est déjà."""
        async with self._engine.begin() as connection:
            created = await connection.execute(
                upsert(ToolQuarantine)
                .values(
                    quarantine_id=uuid4(),
                    server=event.mcp_server,
                    tool=event.tool_name,
                    approved_hash=approved_hash,
                    observed_hash=observed_hash,
                )
                .on_conflict_do_nothing(
                    index_elements=["server", "tool"], index_where=text("released_at IS NULL")
                )
                .returning(ToolQuarantine.quarantine_id)
            )
            if created.scalar_one_or_none() is not None:
                await append(connection, event)

    async def quarantined_tools(self, server: str) -> set[str]:
        async with self._engine.connect() as connection:
            rows = await connection.execute(
                select(ToolQuarantine.tool).where(
                    ToolQuarantine.server == server, ToolQuarantine.released_at.is_(None)
                )
            )
            return set(rows.scalars())


def _changes(activity: Activity) -> dict[Any, Any]:
    """Additions faites par PostgreSQL : deux appels simultanés ne s'effacent pas l'un l'autre."""
    changes: dict[Any, Any] = {
        AgentSession.calls: AgentSession.calls + activity.calls,
        AgentSession.violations: AgentSession.violations + activity.violations,
        AgentSession.response_chars: AgentSession.response_chars + activity.response_chars,
        AgentSession.peak_risk: func.greatest(AgentSession.peak_risk, activity.risk_score),
    }
    for column, value in (
        (AgentSession.tools, activity.tool),
        (AgentSession.refused_targets, activity.refused_target),
    ):
        if value is not None:
            unchanged = or_(column.contains([value]), func.cardinality(column) >= MAX_LISTED)
            changes[column] = case((unchanged, column), else_=func.array_append(column, value))
    if activity.sensitive_resources:
        column = AgentSession.sensitive_resources
        read = func.unnest(cast(sorted(activity.sensitive_resources), ARRAY(Text))).column_valued()
        added = func.array(select(read).where(read != all_(column)).scalar_subquery())
        full = func.cardinality(column) >= MAX_LISTED
        changes[column] = case((full, column), else_=func.array_cat(column, added))
    if activity.exposed:
        changes[AgentSession.exposed_at] = func.coalesce(AgentSession.exposed_at, func.now())
    return changes


async def _reference(connection: AsyncConnection, agent_id: str, current: UUID) -> Reference | None:
    """Une session refusée ou exposée à un contenu suspect ne sert pas de modèle."""
    rows = (
        await connection.execute(
            select(AgentSession.calls, AgentSession.tools, AgentSession.sensitive_resources)
            .where(
                AgentSession.agent_id == agent_id,
                AgentSession.session_id != current,
                AgentSession.started_at > func.now() - REFERENCE_AGE,
                AgentSession.last_seen_at < func.now() - SESSION_IDLE,
                AgentSession.calls > 0,
                AgentSession.violations == 0,
                AgentSession.peak_risk < APPROVAL_SCORE,
                AgentSession.exposed_at.is_(None),
            )
            .order_by(AgentSession.started_at.desc())
            .limit(REFERENCE_SESSIONS)
        )
    ).all()
    if len(rows) < 2:
        return None
    calls = [row.calls for row in rows]
    return Reference(
        sessions=len(rows),
        mean_calls=statistics.fmean(calls),
        deviation_calls=statistics.stdev(calls),
        tools=frozenset(tool for row in rows for tool in row.tools),
        has_sensitive_reads=any(row.sensitive_resources for row in rows),
    )
