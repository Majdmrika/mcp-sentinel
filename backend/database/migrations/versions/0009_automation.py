"""Scénarios joués, réponses proposées et messages à l'analyste.

Révision : 0009
Précédente : 0008
"""

from collections.abc import Sequence
from uuid import UUID

import sqlalchemy as sa
from alembic import op

revision: str = "0009"
down_revision: str | None = "0008"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

SCHEMA = "sentinel"
# L'automatisation tourne avec le rôle du récepteur d'alertes. Elle propose une réponse, sans
# pouvoir l'approuver ; l'action porte sur une table qu'elle ne peut ni lire, ni modifier.
GRANTS = (
    "GRANT SELECT, INSERT (incident_id, workflow, status) "
    "ON sentinel.workflow_runs TO sentinel_alerts",
    "GRANT SELECT, INSERT (response_id, incident_id, workflow, kind, target, reason) "
    "ON sentinel.response_actions TO sentinel_alerts",
    "GRANT INSERT (incident_id, severity, message) ON sentinel.notifications TO sentinel_alerts",
)


def upgrade() -> None:
    timestamp = sa.DateTime(timezone=True)
    now = sa.func.now()

    def incident(*, key: bool = False) -> sa.Column[UUID]:
        target = sa.ForeignKey("sentinel.incidents.incident_id")
        return sa.Column("incident_id", sa.Uuid(), target, nullable=False, primary_key=key)

    op.create_table(
        "workflow_runs",
        incident(key=True),
        sa.Column("workflow", sa.String(60), primary_key=True),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("finished_at", timestamp, nullable=False, server_default=now),
        sa.CheckConstraint("status IN ('completed', 'failed')", name="known_run_status"),
        schema=SCHEMA,
    )
    op.create_table(
        "response_actions",
        sa.Column("response_id", sa.Uuid(), primary_key=True),
        sa.Column("number", sa.BigInteger(), sa.Identity(always=True), nullable=False, unique=True),
        incident(),
        sa.Column("workflow", sa.String(60), nullable=False),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("target", sa.String(200), nullable=False),
        sa.Column("reason", sa.String(300), nullable=False),
        sa.Column("proposed_at", timestamp, nullable=False, server_default=now),
        sa.Column("decision", sa.String(16)),
        sa.Column("decided_at", timestamp),
        sa.Column("decided_by", sa.String(64)),
        sa.Column("decision_reason", sa.Text()),
        sa.Column("outcome", sa.String(200)),
        sa.UniqueConstraint("incident_id", "kind", "target", name="uq_response_actions_once"),
        sa.CheckConstraint("kind IN ('revoke_tokens')", name="known_kind"),
        sa.CheckConstraint("decision IN ('approved', 'refused')", name="known_response_decision"),
        sa.CheckConstraint(
            "num_nonnulls(decision, decided_at, decided_by, decision_reason) IN (0, 4)",
            name="complete_response_decision",
        ),
        sa.CheckConstraint(
            "(decision IS NOT DISTINCT FROM 'approved') = (outcome IS NOT NULL)",
            name="executed_if_approved",
        ),
        schema=SCHEMA,
    )
    op.create_table(
        "notifications",
        sa.Column("notification_id", sa.BigInteger(), sa.Identity(always=True), primary_key=True),
        incident(),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("message", sa.Text(), nullable=False),
        sa.Column("created_at", timestamp, nullable=False, server_default=now),
        sa.Column("read_at", timestamp),
        sa.Column("read_by", sa.String(64)),
        sa.CheckConstraint("(read_at IS NULL) = (read_by IS NULL)", name="complete_reading"),
        schema=SCHEMA,
    )
    op.create_index(
        "ix_sentinel_notifications_unread",
        "notifications",
        ["notification_id"],
        schema=SCHEMA,
        postgresql_where=sa.text("read_at IS NULL"),
    )
    for statement in GRANTS:
        op.execute(statement)


def downgrade() -> None:
    for table in ("notifications", "response_actions", "workflow_runs"):
        op.drop_table(table, schema=SCHEMA)
