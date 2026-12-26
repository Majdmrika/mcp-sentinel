"""Incidents, leurs alertes et leur historique.

Révision : 0008
Précédente : 0007
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0008"
down_revision: str | None = "0007"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

SCHEMA = "sentinel"
CLUES = ("attack_types", "tools", "resources")
# Le récepteur d'alertes ouvre un incident et le complète. Il ne peut ni le prendre en charge, ni le
# clore, ni le rouvrir, ni récrire son historique : ces gestes sont ceux d'un humain.
GRANTS = (
    "GRANT UPDATE (attack_types, tools, resources) ON sentinel.splunk_alerts TO sentinel_alerts",
    "GRANT SELECT, "
    "INSERT (incident_id, title, subject, severity, playbook, opened_by, last_alert_at), "
    "UPDATE (severity, last_alert_at, revision, updated_at) "
    "ON sentinel.incidents TO sentinel_alerts",
    "GRANT SELECT, INSERT ON sentinel.incident_alerts TO sentinel_alerts",
    "GRANT INSERT ON sentinel.incident_entries TO sentinel_alerts",
)


def upgrade() -> None:
    timestamp = sa.DateTime(timezone=True)
    now = sa.func.now()
    for name in CLUES:
        # Les alertes déjà reçues restent sans cette précision.
        op.add_column(
            "splunk_alerts",
            sa.Column(name, postgresql.ARRAY(sa.String(200)), nullable=False, server_default="{}"),
            schema=SCHEMA,
        )
        op.alter_column("splunk_alerts", name, server_default=None, schema=SCHEMA)
    op.create_table(
        "incidents",
        sa.Column("incident_id", sa.Uuid(), primary_key=True),
        sa.Column("number", sa.BigInteger(), sa.Identity(always=True), nullable=False, unique=True),
        sa.Column("title", sa.String(450), nullable=False),
        sa.Column("subject", sa.String(220), nullable=False),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("status", sa.String(16), nullable=False, server_default="new"),
        sa.Column("assignee", sa.String(64)),
        sa.Column("playbook", sa.String(60)),
        sa.Column("revision", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("opened_at", timestamp, nullable=False, server_default=now),
        sa.Column("opened_by", sa.String(64), nullable=False),
        sa.Column("last_alert_at", timestamp, nullable=False),
        sa.Column("updated_at", timestamp, nullable=False, server_default=now),
        sa.Column("verdict", sa.String(16)),
        sa.Column("summary", sa.Text()),
        sa.Column("closed_at", timestamp),
        sa.Column("closed_by", sa.String(64)),
        sa.CheckConstraint("status IN ('new', 'in_progress', 'closed')", name="known_status"),
        sa.CheckConstraint(
            "verdict IN ('confirmed', 'false_positive', 'exercise', 'inconclusive')",
            name="known_verdict",
        ),
        sa.CheckConstraint(
            "num_nonnulls(verdict, summary, closed_at, closed_by) "
            "= CASE WHEN status = 'closed' THEN 4 ELSE 0 END",
            name="closed_with_reason",
        ),
        schema=SCHEMA,
    )
    op.create_index("ix_sentinel_incidents_subject", "incidents", ["subject"], schema=SCHEMA)
    op.create_table(
        "incident_alerts",
        sa.Column(
            "incident_id",
            sa.Uuid(),
            sa.ForeignKey("sentinel.incidents.incident_id"),
            primary_key=True,
        ),
        sa.Column(
            "alert_id",
            sa.Uuid(),
            sa.ForeignKey("sentinel.splunk_alerts.alert_id"),
            primary_key=True,
        ),
        sa.Column("linked_at", timestamp, nullable=False, server_default=now),
        schema=SCHEMA,
    )
    op.create_index(
        "ix_sentinel_incident_alerts_alert_id", "incident_alerts", ["alert_id"], schema=SCHEMA
    )
    op.create_table(
        "incident_entries",
        sa.Column(
            "incident_id",
            sa.Uuid(),
            sa.ForeignKey("sentinel.incidents.incident_id"),
            primary_key=True,
        ),
        sa.Column("revision", sa.Integer(), primary_key=True, autoincrement=False),
        sa.Column("recorded_at", timestamp, nullable=False, server_default=now),
        sa.Column("action", sa.String(16), nullable=False),
        sa.Column("author", sa.String(64), nullable=False),
        sa.Column("text", sa.Text(), nullable=False),
        sa.Column("alert_id", sa.Uuid(), sa.ForeignKey("sentinel.splunk_alerts.alert_id")),
        schema=SCHEMA,
    )
    for statement in GRANTS:
        op.execute(statement)


def downgrade() -> None:
    for table in ("incident_entries", "incident_alerts", "incidents"):
        op.drop_table(table, schema=SCHEMA)
    for name in CLUES:
        op.drop_column("splunk_alerts", name, schema=SCHEMA)
