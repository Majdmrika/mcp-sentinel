"""Techniques MITRE ATLAS de chaque alerte.

Révision : 0007
Précédente : 0006
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0007"
down_revision: str | None = "0006"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

SCHEMA = "sentinel"


def upgrade() -> None:
    # Les alertes déjà reçues restent sans technique ici ; Splunk les retrouve par leur règle.
    op.add_column(
        "splunk_alerts",
        sa.Column(
            "atlas_techniques",
            postgresql.ARRAY(sa.String(200)),
            nullable=False,
            server_default="{}",
        ),
        schema=SCHEMA,
    )
    op.alter_column("splunk_alerts", "atlas_techniques", server_default=None, schema=SCHEMA)
    op.execute("GRANT UPDATE (atlas_techniques) ON sentinel.splunk_alerts TO sentinel_alerts")


def downgrade() -> None:
    op.drop_column("splunk_alerts", "atlas_techniques", schema=SCHEMA)
