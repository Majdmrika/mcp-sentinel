"""Alertes reçues de Splunk.

Révision : 0006
Précédente : 0005
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0006"
down_revision: str | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

SCHEMA = "sentinel"
# Le récepteur ajoute des alertes et complète celles qui continuent. Il ne peut ni en effacer, ni
# changer leur règle ou leur gravité, ni lire le journal.
GRANTS = (
    "GRANT USAGE ON SCHEMA sentinel TO sentinel_alerts",
    "GRANT SELECT, INSERT, "
    "UPDATE (evidence, last_seen, event_count, sessions, event_ids, updated_at) "
    "ON sentinel.splunk_alerts TO sentinel_alerts",
    "GRANT INSERT ON sentinel.event_outbox TO sentinel_alerts",
)


def upgrade() -> None:
    names = postgresql.ARRAY(sa.String(200))
    ids = postgresql.ARRAY(sa.Uuid())
    timestamp = sa.DateTime(timezone=True)
    op.create_table(
        "splunk_alerts",
        sa.Column("alert_id", sa.Uuid(), primary_key=True),
        sa.Column("alert_key", sa.String(400), nullable=False, unique=True),
        sa.Column("rule_id", sa.String(7), nullable=False),
        sa.Column("rule_name", sa.String(200), nullable=False),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("evidence", sa.Text(), nullable=False),
        sa.Column("first_seen", timestamp, nullable=False),
        sa.Column("last_seen", timestamp, nullable=False),
        sa.Column("event_count", sa.Integer(), nullable=False),
        sa.Column("agents", names, nullable=False),
        sa.Column("users", names, nullable=False),
        sa.Column("servers", names, nullable=False),
        sa.Column("sessions", ids, nullable=False),
        sa.Column("event_ids", ids, nullable=False),
        sa.Column("splunk_sid", sa.String(200), nullable=False),
        sa.Column("received_at", timestamp, nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", timestamp, nullable=False, server_default=sa.func.now()),
        schema=SCHEMA,
    )
    for statement in GRANTS:
        op.execute(statement)


def downgrade() -> None:
    op.execute("REVOKE INSERT ON sentinel.event_outbox FROM sentinel_alerts")
    op.drop_table("splunk_alerts", schema=SCHEMA)
    op.execute("REVOKE USAGE ON SCHEMA sentinel FROM sentinel_alerts")
