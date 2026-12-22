from collections.abc import Callable
from pathlib import Path

import pytest
from pydantic import ValidationError

from backend.core.config import Settings, load_settings
from tests.conftest import FAKE_PASSWORD


@pytest.mark.usefixtures("clean_env")
def test_missing_password_stops_startup(tmp_path: Path) -> None:
    with pytest.raises(ValidationError, match="database_password"):
        load_settings(tmp_path)


@pytest.mark.usefixtures("clean_env")
def test_short_password_is_refused_without_being_shown(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENTINEL_DATABASE_PASSWORD", "tropcourt")
    with pytest.raises(ValidationError) as caught:
        load_settings(Path("/absent"))
    assert "tropcourt" not in str(caught.value)


@pytest.mark.usefixtures("clean_env")
def test_password_is_read_from_docker_secret(tmp_path: Path) -> None:
    (tmp_path / "sentinel_database_password").write_text(FAKE_PASSWORD, encoding="utf-8")
    assert load_settings(tmp_path).database_password.get_secret_value() == FAKE_PASSWORD


@pytest.mark.usefixtures("clean_env")
def test_production_is_the_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENTINEL_DATABASE_PASSWORD", FAKE_PASSWORD)
    assert load_settings(Path("/absent")).environment == "production"


def test_password_never_appears_in_text_forms(make_settings: Callable[..., Settings]) -> None:
    settings = make_settings()
    for text in (
        repr(settings),
        str(settings),
        settings.model_dump_json(),
        str(settings.database_url),
    ):
        assert FAKE_PASSWORD not in text


def test_password_with_special_characters_survives_the_url(
    make_settings: Callable[..., Settings],
) -> None:
    password = "a@b:c/d?e#f%20&g=h"  # noqa: S105 - valeur factice
    assert make_settings(database_password=password).database_url.password == password
