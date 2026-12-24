"""Suit l'envoi des événements vers Splunk.

Révision : 0005
Précédente : 0004
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

SCHEMA = "sentinel"
# Un événement livré est conservé 30 jours. L'ancienneté se mesure sur `recorded_at`, que
# l'expéditeur ne peut pas modifier : même compromis, il ne peut effacer aucun événement récent.
PURGE = """
CREATE FUNCTION sentinel.purge_delivered_events() RETURNS bigint
LANGUAGE sql SECURITY DEFINER SET search_path = '' AS $$
    WITH purged AS (
        DELETE FROM sentinel.event_outbox
        WHERE delivered_at IS NOT NULL AND recorded_at < now() - interval '30 days'
        RETURNING 1
    )
    SELECT count(*) FROM purged
$$
"""
GRANTS = (
    "REVOKE ALL ON FUNCTION sentinel.purge_delivered_events() FROM PUBLIC",
    "GRANT USAGE ON SCHEMA sentinel TO sentinel_shipper",
    "GRANT SELECT, UPDATE (delivered_at, rejected_at, rejection) "
    "ON sentinel.event_outbox TO sentinel_shipper",
    "GRANT SELECT, UPDATE ON sentinel.delivery_status TO sentinel_shipper",
    "GRANT EXECUTE ON FUNCTION sentinel.purge_delivered_events() TO sentinel_shipper",
)


def upgrade() -> None:
    op.add_column(
        "event_outbox", sa.Column("delivered_at", sa.DateTime(timezone=True)), schema=SCHEMA
    )
    op.add_column(
        "event_outbox", sa.Column("rejected_at", sa.DateTime(timezone=True)), schema=SCHEMA
    )
    op.add_column("event_outbox", sa.Column("rejection", sa.String(200)), schema=SCHEMA)
    op.create_check_constraint(
        "one_outcome",
        "event_outbox",
        "num_nonnulls(delivered_at, rejected_at) <= 1 "
        "AND (rejected_at IS NULL) = (rejection IS NULL)",
        schema=SCHEMA,
    )
    op.create_index(
        "ix_sentinel_event_outbox_pending",
        "event_outbox",
        ["sequence"],
        schema=SCHEMA,
        postgresql_where=sa.text("delivered_at IS NULL AND rejected_at IS NULL"),
    )
    op.create_table(
        "delivery_status",
        sa.Column("id", sa.SmallInteger(), primary_key=True, autoincrement=False),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("since", sa.DateTime(timezone=True), nullable=False),
        sa.Column("detail", sa.String(200)),
        sa.Column("last_delivery_at", sa.DateTime(timezone=True)),
        sa.CheckConstraint("id = 1", name="single_row"),
        sa.CheckConstraint(
            "state IN ('stopped', 'delivering', 'retrying', 'suspended')", name="known_state"
        ),
        schema=SCHEMA,
    )
    op.execute(
        "INSERT INTO sentinel.delivery_status (id, state, since) VALUES (1, 'stopped', now())"
    )
    op.execute(PURGE)
    for statement in GRANTS:
        op.execute(statement)


def downgrade() -> None:
    op.execute("REVOKE USAGE ON SCHEMA sentinel FROM sentinel_shipper")
    op.execute("REVOKE ALL ON sentinel.event_outbox FROM sentinel_shipper")
    op.execute("DROP FUNCTION sentinel.purge_delivered_events()")
    op.drop_table("delivery_status", schema=SCHEMA)
    op.drop_index("ix_sentinel_event_outbox_pending", "event_outbox", schema=SCHEMA)
    op.drop_constraint("one_outcome", "event_outbox", schema=SCHEMA, type_="check")
    for column in ("rejection", "rejected_at", "delivered_at"):
        op.drop_column("event_outbox", column, schema=SCHEMA)
