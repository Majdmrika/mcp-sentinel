"""Crée le schéma applicatif.

Révision : 0001
Précédente : aucune
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0001"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("CREATE SCHEMA sentinel")


def downgrade() -> None:
    # Sans CASCADE : PostgreSQL refuse de supprimer un schéma qui contient encore des tables.
    op.execute("DROP SCHEMA sentinel")
