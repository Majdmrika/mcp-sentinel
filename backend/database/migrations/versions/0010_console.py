"""Comptes et sessions de la console, et droits de son rôle PostgreSQL.

Révision : 0010
Précédente : 0009
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0010"
down_revision: str | None = "0009"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

SCHEMA = "sentinel"
# La console lit presque tout et écrit les gestes d'un humain, colonne par colonne. Elle ne peut ni
# créer un compte ou un jeton d'agent, ni changer un mot de passe ou un rôle, ni effacer une trace.
GRANTS = (
    "GRANT USAGE ON SCHEMA sentinel TO sentinel_console",
    "GRANT SELECT ON public.alembic_version TO sentinel_console",
    "GRANT SELECT ON sentinel.console_users TO sentinel_console",
    "GRANT SELECT, INSERT, UPDATE (last_seen_at), DELETE "
    "ON sentinel.console_sessions TO sentinel_console",
    "GRANT SELECT ON sentinel.agent_sessions, sentinel.splunk_alerts, sentinel.incidents, "
    "sentinel.incident_alerts, sentinel.incident_entries, sentinel.workflow_runs, "
    "sentinel.response_actions, sentinel.notifications, sentinel.tool_quarantines, "
    "sentinel.approvals, sentinel.policy_approvals, sentinel.delivery_status, "
    "sentinel.event_outbox TO sentinel_console",
    "GRANT INSERT ON sentinel.incidents, sentinel.incident_alerts, sentinel.incident_entries, "
    "sentinel.policy_approvals, sentinel.event_outbox TO sentinel_console",
    "GRANT UPDATE (status, assignee, revision, updated_at, verdict, summary, closed_at, closed_by) "
    "ON sentinel.incidents TO sentinel_console",
    "GRANT UPDATE (decision, decided_at, decided_by, decision_reason, outcome) "
    "ON sentinel.response_actions TO sentinel_console",
    "GRANT UPDATE (read_at, read_by) ON sentinel.notifications TO sentinel_console",
    "GRANT UPDATE (decision, decided_at, decided_by, decision_reason, expires_at) "
    "ON sentinel.approvals TO sentinel_console",
    "GRANT UPDATE (released_at, released_by, release_reason) "
    "ON sentinel.tool_quarantines TO sentinel_console",
    # Sans token_hash. Révoquer est possible, rendre un jeton valable ou en créer un ne l'est pas.
    "GRANT SELECT (token_id, agent_id, user_id, label, issued_at, expires_at, revoked_at), "
    "UPDATE (revoked_at) ON sentinel.agent_tokens TO sentinel_console",
)
# Une révocation est définitive : personne ne peut remettre un jeton en service.
KEEP_REVOKED = """
CREATE FUNCTION sentinel.keep_revoked() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
        RAISE EXCEPTION 'un jeton révoqué ne peut pas être remis en service';
    END IF;
    RETURN NEW;
END $$
"""


def upgrade() -> None:
    timestamp = sa.DateTime(timezone=True)
    now = sa.func.now()
    op.create_table(
        "console_users",
        sa.Column("user_id", sa.Uuid(), primary_key=True),
        sa.Column("name", sa.String(64), nullable=False, unique=True),
        sa.Column("role", sa.String(16), nullable=False),
        sa.Column("password_hash", sa.String(200), nullable=False),
        sa.Column("created_at", timestamp, nullable=False, server_default=now),
        sa.Column("created_by", sa.String(64), nullable=False),
        sa.Column("disabled_at", timestamp),
        sa.CheckConstraint("name ~ '^[a-z][a-z0-9._-]{1,63}$'", name="plain_name"),
        sa.CheckConstraint("role IN ('viewer', 'analyst', 'admin')", name="known_role"),
        schema=SCHEMA,
    )
    op.create_table(
        "console_sessions",
        sa.Column("session_id", sa.Uuid(), primary_key=True),
        sa.Column("token_hash", sa.String(64), nullable=False, unique=True),
        sa.Column(
            "user_id",
            sa.Uuid(),
            sa.ForeignKey("sentinel.console_users.user_id"),
            nullable=False,
            index=True,
        ),
        sa.Column("created_at", timestamp, nullable=False, server_default=now),
        sa.Column("last_seen_at", timestamp, nullable=False, server_default=now),
        sa.Column("expires_at", timestamp, nullable=False),
        schema=SCHEMA,
    )
    op.execute(KEEP_REVOKED)
    op.execute(
        "CREATE TRIGGER keep_revoked BEFORE UPDATE OF revoked_at ON sentinel.agent_tokens "
        "FOR EACH ROW EXECUTE FUNCTION sentinel.keep_revoked()"
    )
    for grant in GRANTS:
        op.execute(grant)


def downgrade() -> None:
    op.execute("REVOKE ALL ON ALL TABLES IN SCHEMA sentinel FROM sentinel_console")
    op.execute(
        "REVOKE SELECT (token_id, agent_id, user_id, label, issued_at, expires_at, revoked_at), "
        "UPDATE (revoked_at) ON sentinel.agent_tokens FROM sentinel_console"
    )
    op.execute("REVOKE ALL ON public.alembic_version FROM sentinel_console")
    op.execute("REVOKE USAGE ON SCHEMA sentinel FROM sentinel_console")
    op.execute("DROP TRIGGER keep_revoked ON sentinel.agent_tokens")
    op.execute("DROP FUNCTION sentinel.keep_revoked()")
    op.drop_table("console_sessions", schema=SCHEMA)
    op.drop_table("console_users", schema=SCHEMA)
