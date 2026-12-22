"""Ces tests exigent un PostgreSQL jetable : passer par scripts/test-integration.sh."""

from collections.abc import Iterator
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config

from backend.core.config import Settings, load_settings

ROOT = Path(__file__).parents[2]


@pytest.fixture(scope="session")
def settings() -> Settings:
    loaded = load_settings()
    # Les tests annulent des migrations : refuser toute base qui n'est pas jetable.
    if loaded.environment != "test" or not loaded.database_name.endswith("_test"):
        pytest.exit("Base refusée : lancer scripts/test-integration.sh.", returncode=2)
    return loaded.model_copy(update={"allowed_hosts": ("testserver",)})


@pytest.fixture
def alembic_config(settings: Settings) -> Config:
    return Config(str(ROOT / "alembic.ini"))


@pytest.fixture
def migrated(alembic_config: Config) -> Iterator[Config]:
    command.upgrade(alembic_config, "head")
    yield alembic_config
    command.downgrade(alembic_config, "base")
