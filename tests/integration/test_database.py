import asyncio
from typing import Any

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import text
from sqlalchemy.exc import OperationalError
from starlette.testclient import TestClient

from backend.api.app import create_app
from backend.core.config import Settings
from backend.database.engine import build_engine


def query(settings: Settings, sql: str) -> list[tuple[Any, ...]]:
    async def run() -> list[tuple[Any, ...]]:
        engine = build_engine(settings)
        try:
            async with engine.connect() as connection:
                return [tuple(row) for row in await connection.execute(text(sql))]
        finally:
            await engine.dispose()

    return asyncio.run(run())


def schemas(settings: Settings) -> set[str]:
    return {row[0] for row in query(settings, "SELECT nspname FROM pg_namespace")}


def test_not_ready_before_migrations(settings: Settings) -> None:
    with TestClient(create_app(settings)) as client:
        response = client.get("/api/health/ready")
    assert response.status_code == 503
    assert response.json()["migrations"] == "outdated"


@pytest.mark.usefixtures("migrated")
def test_ready_after_migrations(settings: Settings) -> None:
    with TestClient(create_app(settings)) as client:
        response = client.get("/api/health/ready")
    assert response.status_code == 200
    assert response.json() == {"status": "ready", "database": "ok", "migrations": "ok"}


def test_migrations_can_be_undone_and_replayed(settings: Settings, alembic_config: Config) -> None:
    command.upgrade(alembic_config, "head")
    assert "sentinel" in schemas(settings)
    command.downgrade(alembic_config, "base")
    assert "sentinel" not in schemas(settings)
    command.upgrade(alembic_config, "head")
    assert "sentinel" in schemas(settings)
    command.downgrade(alembic_config, "base")


def test_models_match_migrations(migrated: Config) -> None:
    command.check(migrated)


def test_application_role_has_no_administrative_privilege(settings: Settings) -> None:
    rows = query(
        settings,
        "SELECT rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls "
        "FROM pg_roles WHERE rolname = current_user",
    )
    assert rows == [(False, False, False, False, False)]


def test_wrong_password_is_refused(settings: Settings) -> None:
    wrong = Settings.model_validate(
        settings.model_dump() | {"database_password": "mauvais-mot-de-passe-de-test"}
    )
    with pytest.raises(OperationalError, match="password authentication failed"):
        query(wrong, "SELECT 1")
    with TestClient(create_app(wrong)) as client:
        assert client.get("/api/health/ready").json()["database"] == "unreachable"
