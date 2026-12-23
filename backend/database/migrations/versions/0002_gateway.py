"""Crée les tables de la passerelle et les droits de son rôle.

Révision : 0002
Précédente : 0001
"""

from collections.abc import Sequence
from datetime import datetime

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

SCHEMA = "sentinel"
# La passerelle est exposée aux agents. Elle ajoute au journal sans pouvoir le relire, le modifier
# ni l'effacer ; elle ne crée pas de jeton et ne lève pas de quarantaine.
GRANTS = (
    "GRANT USAGE ON SCHEMA sentinel TO sentinel_gateway",
    "GRANT SELECT ON sentinel.agent_tokens TO sentinel_gateway",
    "GRANT SELECT, INSERT, UPDATE (last_seen_at) ON sentinel.agent_sessions TO sentinel_gateway",
    "GRANT INSERT ON sentinel.event_outbox TO sentinel_gateway",
    "GRANT SELECT, INSERT ON sentinel.tool_quarantines TO sentinel_gateway",
)


def _now(name: str) -> sa.Column[datetime]:
    return sa.Column(
        name, sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
    )


def upgrade() -> None:
    op.create_table(
        "agent_tokens",
        sa.Column("token_id", sa.Uuid(), primary_key=True),
        sa.Column("token_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("agent_id", sa.String(64), nullable=False),
        sa.Column("label", sa.String(64), nullable=False),
        sa.Column("audience", sa.String(200), nullable=False),
        _now("issued_at"),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True)),
        schema=SCHEMA,
    )
    op.create_table(
        "agent_sessions",
        sa.Column("session_id", sa.Uuid(), primary_key=True),
        sa.Column(
            "token_id", sa.Uuid(), sa.ForeignKey("sentinel.agent_tokens.token_id"), nullable=False
        ),
        sa.Column("agent_id", sa.String(64), nullable=False),
        _now("started_at"),
        _now("last_seen_at"),
        schema=SCHEMA,
    )
    op.create_index(
        "ix_sentinel_agent_sessions_token_id", "agent_sessions", ["token_id"], schema=SCHEMA
    )
    op.create_table(
        "event_outbox",
        sa.Column("sequence", sa.BigInteger(), sa.Identity(always=True), primary_key=True),
        sa.Column("event_id", sa.Uuid(), nullable=False, unique=True),
        _now("recorded_at"),
        sa.Column("payload", postgresql.JSONB(), nullable=False),
        schema=SCHEMA,
    )
    op.create_table(
        "tool_quarantines",
        sa.Column("quarantine_id", sa.Uuid(), primary_key=True),
        sa.Column("server", sa.String(64), nullable=False),
        sa.Column("tool", sa.String(64), nullable=False),
        sa.Column("approved_hash", sa.String(64), nullable=False),
        sa.Column("observed_hash", sa.String(64), nullable=False),
        _now("quarantined_at"),
        sa.Column("released_at", sa.DateTime(timezone=True)),
        sa.Column("released_by", sa.String(64)),
        sa.Column("release_reason", sa.String(200)),
        schema=SCHEMA,
    )
    op.create_index(
        "uq_tool_quarantines_active",
        "tool_quarantines",
        ["server", "tool"],
        unique=True,
        postgresql_where=sa.text("released_at IS NULL"),
        schema=SCHEMA,
    )
    for statement in GRANTS:
        op.execute(statement)


def downgrade() -> None:
    for table in ("tool_quarantines", "event_outbox", "agent_sessions", "agent_tokens"):
        op.drop_table(table, schema=SCHEMA)
    op.execute("REVOKE USAGE ON SCHEMA sentinel FROM sentinel_gateway")
