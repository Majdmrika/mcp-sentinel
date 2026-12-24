"""Ajoute l'utilisateur des jetons, les approbations humaines et les versions approuvées des règles.

Révision : 0004
Précédente : 0003
"""

from collections.abc import Sequence
from datetime import datetime

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

SCHEMA = "sentinel"
# La passerelle demande et utilise une approbation. Elle ne peut ni en accorder une, ni approuver
# une version des règles, ni relire les arguments montrés à l'humain.
GRANTS = (
    "GRANT INSERT (approval_id, correlation_id, agent_id, user_id, tool, args_hash, "
    "tool_definition_hash, policy_hash, resource, reason, risk_score, details, expires_at) "
    "ON sentinel.approvals TO sentinel_gateway",
    "GRANT SELECT (approval_id, agent_id, user_id, tool, args_hash, tool_definition_hash, "
    "policy_hash, risk_score, requested_at, expires_at, decision, decided_by, used_at) "
    "ON sentinel.approvals TO sentinel_gateway",
    "GRANT UPDATE (used_at) ON sentinel.approvals TO sentinel_gateway",
    "GRANT SELECT (sequence, policy_hash) ON sentinel.policy_approvals TO sentinel_gateway",
)


def _now(name: str) -> sa.Column[datetime]:
    return sa.Column(
        name, sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
    )


def upgrade() -> None:
    # Vide pour les jetons existants : ils sont refusés, et expirent en 24 h au plus.
    op.add_column("agent_tokens", sa.Column("user_id", sa.String(64)), schema=SCHEMA)
    op.create_table(
        "approvals",
        sa.Column("approval_id", sa.Uuid(), primary_key=True),
        sa.Column("correlation_id", sa.Uuid(), nullable=False),
        sa.Column("agent_id", sa.String(64), nullable=False),
        sa.Column("user_id", sa.String(64), nullable=False),
        sa.Column("tool", sa.String(64), nullable=False),
        sa.Column("args_hash", sa.String(64), nullable=False),
        sa.Column("tool_definition_hash", sa.String(64), nullable=False),
        sa.Column("policy_hash", sa.String(64), nullable=False),
        sa.Column("resource", sa.String(300)),
        sa.Column("reason", sa.String(64), nullable=False),
        sa.Column("risk_score", sa.Integer(), nullable=False),
        sa.Column("details", postgresql.JSONB(), nullable=False),
        _now("requested_at"),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("decision", sa.String(16)),
        sa.Column("decided_at", sa.DateTime(timezone=True)),
        sa.Column("decided_by", sa.String(64)),
        sa.Column("decision_reason", sa.String(200)),
        sa.Column("used_at", sa.DateTime(timezone=True)),
        sa.CheckConstraint("decision IN ('granted', 'refused')", name="known_decision"),
        sa.CheckConstraint(
            "num_nonnulls(decision, decided_at, decided_by, decision_reason) IN (0, 4)",
            name="complete_decision",
        ),
        sa.CheckConstraint(
            "used_at IS NULL OR decision IS NOT DISTINCT FROM 'granted'", name="used_once_granted"
        ),
        schema=SCHEMA,
    )
    op.create_index(
        "ix_sentinel_approvals_agent_id", "approvals", ["agent_id", "expires_at"], schema=SCHEMA
    )
    op.create_table(
        "policy_approvals",
        sa.Column("sequence", sa.BigInteger(), sa.Identity(always=True), primary_key=True),
        sa.Column("policy_hash", sa.String(64), nullable=False),
        # Copie exacte des règles relues : permet de montrer ce qui a changé depuis.
        sa.Column("content", postgresql.JSONB(), nullable=False),
        _now("approved_at"),
        sa.Column("approved_by", sa.String(64), nullable=False),
        sa.Column("reason", sa.String(200), nullable=False),
        schema=SCHEMA,
    )
    for statement in GRANTS:
        op.execute(statement)


def downgrade() -> None:
    op.drop_table("policy_approvals", schema=SCHEMA)
    op.drop_table("approvals", schema=SCHEMA)
    op.drop_column("agent_tokens", "user_id", schema=SCHEMA)
