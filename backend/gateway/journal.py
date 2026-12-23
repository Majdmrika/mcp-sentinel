"""Écritures durables de la passerelle : événements, sessions, quarantaines."""

from datetime import timedelta
from uuid import UUID, uuid4

from sqlalchemy import func, insert, select, text, update
from sqlalchemy.dialects.postgresql import insert as upsert
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from backend.database.models import AgentSession, OutboxEvent, ToolQuarantine
from backend.gateway.events import SecurityEvent
from backend.gateway.tokens import Identity

SESSION_IDLE = timedelta(minutes=15)
SESSION_MAX_AGE = timedelta(hours=8)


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

    async def record(self, *events: SecurityEvent) -> None:
        """Rend la main une fois les événements validés par PostgreSQL, sinon lève une erreur."""
        async with self._engine.begin() as connection:
            await append(connection, *events)

    async def session_for(self, identity: Identity) -> UUID:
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
            session_id = (
                await connection.execute(
                    update(AgentSession)
                    .where(AgentSession.session_id == current.scalar_subquery())
                    .values(last_seen_at=func.now())
                    .returning(AgentSession.session_id)
                )
            ).scalar_one_or_none()
            if session_id is None:
                session_id = uuid4()
                await connection.execute(
                    insert(AgentSession).values(
                        session_id=session_id,
                        token_id=identity.token_id,
                        agent_id=identity.agent_id,
                    )
                )
            return session_id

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
