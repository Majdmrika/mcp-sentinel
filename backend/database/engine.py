"""Connexion à PostgreSQL et contrôle de son état."""

import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import Connection
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from backend.core.config import Settings

MIGRATIONS_DIR = Path(__file__).parent / "migrations"
CONNECT_TIMEOUT_SECONDS = 3
COMMAND_TIMEOUT_SECONDS = 10

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class DatabaseStatus:
    database: Literal["ok", "unreachable"]
    migrations: Literal["ok", "outdated", "unknown"]

    @property
    def ready(self) -> bool:
        return self.database == "ok" and self.migrations == "ok"


def build_engine(settings: Settings) -> AsyncEngine:
    return create_async_engine(
        settings.database_url,
        pool_pre_ping=True,
        # Une erreur SQL ne doit pas recopier ses paramètres dans les journaux techniques.
        hide_parameters=True,
        connect_args={
            "timeout": CONNECT_TIMEOUT_SECONDS,
            "command_timeout": COMMAND_TIMEOUT_SECONDS,
            # Le rôle « sentinel » porte le nom de son schéma, que PostgreSQL prendrait alors pour
            # schéma par défaut : Alembic ne reconnaîtrait plus ses propres tables.
            "server_settings": {"search_path": "public"},
        },
    )


def expected_revision() -> str | None:
    """Dernière migration livrée avec le code."""
    return ScriptDirectory(str(MIGRATIONS_DIR)).get_current_head()


def _applied_revision(connection: Connection) -> str | None:
    return MigrationContext.configure(connection).get_current_revision()


async def check_database(engine: AsyncEngine, expected: str | None) -> DatabaseStatus:
    """Vérifie que la base répond et que son schéma correspond au code."""
    try:
        async with engine.connect() as connection:
            applied = await connection.run_sync(_applied_revision)
    except (SQLAlchemyError, OSError, TimeoutError) as exc:
        logger.warning("PostgreSQL ne répond pas : %s: %s", type(exc).__name__, exc)
        return DatabaseStatus(database="unreachable", migrations="unknown")
    if applied != expected:
        logger.warning("Migration appliquée %s, attendue %s", applied, expected)
        return DatabaseStatus(database="ok", migrations="outdated")
    return DatabaseStatus(database="ok", migrations="ok")
