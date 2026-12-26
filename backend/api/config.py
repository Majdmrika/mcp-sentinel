"""Configuration de la console."""

from pathlib import Path

from pydantic import HttpUrl

from backend.core.config import DOCKER_SECRETS_DIR, Settings
from backend.gateway.config import POLICIES_DIR
from backend.integrations.splunk.config import ConsoleSplunkSettings


class ConsoleSettings(Settings):
    """La console a son propre rôle PostgreSQL : ses droits sont dans la migration 0010."""

    database_user: str = "sentinel_console"
    opa_url: str = "http://opa:8181"
    gateway_health_url: str = "http://gateway:8100/health/ready"
    # Adresse de Splunk pour le navigateur : un simple lien, sans identifiant.
    splunk_web_url: HttpUrl = HttpUrl("http://127.0.0.1:8000")
    tools_file: Path = POLICIES_DIR / "tools.yaml"
    catalog_file: Path = POLICIES_DIR / "catalog.json"
    # Interface construite par l'image. Absente en développement, où Vite la sert.
    interface_dir: Path = Path("/app/interface")


def load_console_settings(
    secrets_dir: Path = DOCKER_SECRETS_DIR,
) -> tuple[ConsoleSettings, ConsoleSplunkSettings]:
    secrets = secrets_dir if secrets_dir.is_dir() else None
    return ConsoleSettings(_secrets_dir=secrets), ConsoleSplunkSettings(_secrets_dir=secrets)
