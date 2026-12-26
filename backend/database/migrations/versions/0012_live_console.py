"""Priorité des incidents, annonce de ce qui change, et lecture rapide des battements.

Révision : 0012
Précédente : 0011
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0012"
down_revision: str | None = "0011"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

SCHEMA = "sentinel"
# Ce que la console annonce aux navigateurs ouverts. Le nom seulement, jamais le contenu : chacun
# relit ensuite l'API, qui vérifie ses droits.
ANNOUNCED = {
    "splunk_alerts": "alerts",
    "incidents": "incidents",
    "response_actions": "responses",
    "notifications": "notifications",
    "approvals": "approvals",
    "tool_quarantines": "quarantines",
    "policy_approvals": "policies",
    "agent_tokens": "tokens",
}
ANNOUNCE = """
CREATE FUNCTION sentinel.announce() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_notify('sentinel_changes', TG_ARGV[0]);
    IF TG_TABLE_NAME = 'incidents' THEN
        PERFORM pg_notify('sentinel_changes', 'incident:' || NEW.number);
    END IF;
    RETURN NULL;
END $$
"""


def upgrade() -> None:
    # Vide : personne n'a choisi, et la priorité suit la gravité.
    op.add_column("incidents", sa.Column("priority", sa.String(2)), schema=SCHEMA)
    op.create_check_constraint(
        "known_priority", "incidents", "priority IN ('P1', 'P2', 'P3', 'P4')", schema=SCHEMA
    )
    op.execute("GRANT UPDATE (priority) ON sentinel.incidents TO sentinel_console")
    op.create_index(
        "ix_sentinel_event_outbox_heartbeats",
        "event_outbox",
        ["recorded_at"],
        schema=SCHEMA,
        postgresql_where=sa.text("payload ->> 'event_type' = 'mcp_heartbeat'"),
    )
    op.create_index(
        "ix_sentinel_splunk_alerts_last_seen", "splunk_alerts", ["last_seen"], schema=SCHEMA
    )
    op.execute(ANNOUNCE)
    for table, name in ANNOUNCED.items():
        op.execute(
            f"CREATE TRIGGER announce AFTER INSERT OR UPDATE ON sentinel.{table} "
            f"FOR EACH ROW EXECUTE FUNCTION sentinel.announce('{name}')"
        )
    # Sa ligne est récrite à chaque envoi : seul un changement d'état mérite d'être annoncé.
    op.execute(
        "CREATE TRIGGER announce AFTER UPDATE ON sentinel.delivery_status "
        "FOR EACH ROW WHEN (OLD.state IS DISTINCT FROM NEW.state) "
        "EXECUTE FUNCTION sentinel.announce('delivery')"
    )


def downgrade() -> None:
    # Ses déclencheurs, un par table, disparaissent avec elle.
    op.execute("DROP FUNCTION sentinel.announce() CASCADE")
    op.drop_index("ix_sentinel_splunk_alerts_last_seen", "splunk_alerts", schema=SCHEMA)
    op.drop_index("ix_sentinel_event_outbox_heartbeats", "event_outbox", schema=SCHEMA)
    # La contrainte et le droit de la console disparaissent avec la colonne.
    op.drop_column("incidents", "priority", schema=SCHEMA)
