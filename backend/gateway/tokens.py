"""Jetons des agents : opaques, courts, liés à une audience, stockés sous forme d'empreinte."""

import hashlib
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from sqlalchemy import insert, select, update
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from backend.database.models import AgentToken

PREFIX = "mcps_"
MAX_LIFETIME = timedelta(hours=24)
_MAX_LENGTH = 100


@dataclass(frozen=True, slots=True)
class Identity:
    """Agent authentifié et utilisateur pour qui il agit, tous deux fixés par le jeton.

    Le jeton lui-même n'est pas conservé : il ne peut pas être relayé.
    """

    agent_id: str
    user_id: str
    token_id: UUID


@dataclass(frozen=True, slots=True)
class Refusal:
    """Jeton refusé. L'agent n'apprend pas pourquoi ; le journal, si."""

    reason: str
    identity: Identity | None = None


def _digest(token: str) -> str:
    # Un condensat simple suffit : le jeton porte 256 bits d'aléa, il n'est pas devinable.
    return hashlib.sha256(token.encode()).hexdigest()


async def verify(engine: AsyncEngine, token: str, audience: str) -> Identity | Refusal:
    if not token.startswith(PREFIX) or len(token) > _MAX_LENGTH:
        return Refusal("malformed_token")
    async with engine.connect() as connection:
        row = (
            await connection.execute(
                select(AgentToken.__table__).where(AgentToken.token_hash == _digest(token))
            )
        ).one_or_none()
    if row is None:
        return Refusal("unknown_token")
    if row.user_id is None:
        # Jeton antérieur à la migration 0004 : personne ne peut dire pour qui il agit.
        return Refusal("token_without_user")
    identity = Identity(row.agent_id, row.user_id, row.token_id)
    if row.revoked_at is not None:
        return Refusal("revoked_token", identity)
    if row.expires_at <= datetime.now(UTC):
        return Refusal("expired_token", identity)
    if row.audience != audience:
        return Refusal("wrong_audience", identity)
    return identity


async def issue(
    connection: AsyncConnection,
    agent_id: str,
    user_id: str,
    label: str,
    audience: str,
    lifetime: timedelta,
) -> tuple[str, UUID]:
    """Crée un jeton. C'est la seule occasion de le lire en clair."""
    if not timedelta(0) < lifetime <= MAX_LIFETIME:
        raise ValueError("durée de vie hors limites (24 h au plus)")
    token = PREFIX + secrets.token_urlsafe(32)
    token_id = uuid4()
    await connection.execute(
        insert(AgentToken).values(
            token_id=token_id,
            token_hash=_digest(token),
            agent_id=agent_id,
            user_id=user_id,
            label=label,
            audience=audience,
            expires_at=datetime.now(UTC) + lifetime,
        )
    )
    return token, token_id


async def revoke(connection: AsyncConnection, agent_id: str) -> list[UUID]:
    """Révoque tous les jetons encore valables d'un agent."""
    now = datetime.now(UTC)
    rows = await connection.execute(
        update(AgentToken)
        .where(
            AgentToken.agent_id == agent_id,
            AgentToken.revoked_at.is_(None),
            AgentToken.expires_at > now,
        )
        .values(revoked_at=now)
        .returning(AgentToken.token_id)
    )
    return list(rows.scalars())
