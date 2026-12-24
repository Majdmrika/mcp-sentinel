"""Ajoute aux sessions l'historique dont le moteur de sécurité a besoin.

Révision : 0003
Précédente : 0002
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

SCHEMA = "sentinel"
COUNTERS = ("calls", "violations", "response_chars", "peak_risk")
LISTS = ("tools", "refused_targets", "sensitive_resources")


def upgrade() -> None:
    for name in COUNTERS:
        op.add_column(
            "agent_sessions",
            sa.Column(name, sa.BigInteger(), server_default="0", nullable=False),
            schema=SCHEMA,
        )
    for name in LISTS:
        op.add_column(
            "agent_sessions",
            sa.Column(name, postgresql.ARRAY(sa.Text()), server_default="{}", nullable=False),
            schema=SCHEMA,
        )
    op.add_column(
        "agent_sessions", sa.Column("exposed_at", sa.DateTime(timezone=True)), schema=SCHEMA
    )
    op.create_index(
        "ix_sentinel_agent_sessions_agent_id",
        "agent_sessions",
        ["agent_id", "started_at"],
        schema=SCHEMA,
    )
    op.execute(
        "GRANT UPDATE (calls, violations, response_chars, peak_risk, tools, refused_targets, "
        "sensitive_resources, exposed_at) ON sentinel.agent_sessions TO sentinel_gateway"
    )


def downgrade() -> None:
    op.drop_index("ix_sentinel_agent_sessions_agent_id", "agent_sessions", schema=SCHEMA)
    for name in ("exposed_at", *LISTS, *COUNTERS):
        op.drop_column("agent_sessions", name, schema=SCHEMA)
