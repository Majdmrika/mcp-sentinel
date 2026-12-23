"""Exécution des migrations Alembic avec la configuration du backend."""

import asyncio

from alembic import context
from sqlalchemy import Connection

from backend.core.config import load_settings
from backend.database import models  # noqa: F401 - déclare les tables à comparer
from backend.database.base import SCHEMA, Base
from backend.database.engine import build_engine


def _only_own_schema(name: str | None, type_: str, _parents: object) -> bool:
    """Ignore les objets qui n'appartiennent pas au schéma de l'application."""
    return type_ != "schema" or name == SCHEMA


def _run(connection: Connection) -> None:
    context.configure(
        connection=connection,
        target_metadata=Base.metadata,
        include_schemas=True,
        include_name=_only_own_schema,
        compare_server_default=True,
    )
    with context.begin_transaction():
        context.run_migrations()


async def _run_online() -> None:
    engine = build_engine(load_settings())
    try:
        async with engine.connect() as connection:
            await connection.run_sync(_run)
            await connection.commit()
    finally:
        await engine.dispose()


if context.is_offline_mode():
    raise SystemExit("Le mode hors ligne d'Alembic n'est pas pris en charge.")
asyncio.run(_run_online())
