"""Une attaque qui dure peut gagner de nouveaux agents : le récepteur complète leurs noms.

Révision : 0011
Précédente : 0010
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0011"
down_revision: str | None = "0010"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("GRANT UPDATE (agents, users, servers) ON sentinel.splunk_alerts TO sentinel_alerts")


def downgrade() -> None:
    op.execute(
        "REVOKE UPDATE (agents, users, servers) ON sentinel.splunk_alerts FROM sentinel_alerts"
    )
