"""Outils communs. Un test ne dépend jamais des variables ``SENTINEL_*`` du poste."""

import os
from collections.abc import Callable

import pytest

from backend.core.config import Settings

FAKE_PASSWORD = "mot-de-passe-de-test-sans-valeur"  # noqa: S105 - valeur factice


@pytest.fixture
def clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in list(os.environ):
        if name.startswith("SENTINEL_"):
            monkeypatch.delenv(name)


@pytest.fixture
def make_settings(clean_env: None) -> Callable[..., Settings]:
    def build(**overrides: object) -> Settings:
        values: dict[str, object] = {
            "environment": "test",
            "database_host": "127.0.0.1",
            "database_password": FAKE_PASSWORD,
            "allowed_hosts": ("testserver",),
        }
        return Settings.model_validate(values | overrides)

    return build
