"""Configuration de l'envoi vers Splunk : variables ``SPLUNK_*`` et secrets Docker."""

import ssl
from pathlib import Path
from typing import Annotated

from pydantic import AfterValidator, Field, HttpUrl, SecretStr, UrlConstraints
from pydantic_settings import BaseSettings, SettingsConfigDict

from backend.core.config import DOCKER_SECRETS_DIR, Settings


def _only_true(value: bool) -> bool:
    if not value:
        raise ValueError("vérification TLS obligatoire ; indiquer l'autorité dans SPLUNK_CA_FILE")
    return value


HttpsUrl = Annotated[HttpUrl, UrlConstraints(allowed_schemes=["https"])]


class SplunkConnection(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SPLUNK_", frozen=True, hide_input_in_errors=True)

    verify_tls: Annotated[bool, AfterValidator(_only_true)] = True
    # Autorité qui a signé le certificat de Splunk.
    ca_file: Path = DOCKER_SECRETS_DIR / "splunk_ca"

    def tls_context(self) -> ssl.SSLContext:
        """N'accepte que l'autorité indiquée, jamais celles du système."""
        context = ssl.create_default_context(cafile=str(self.ca_file))
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        return context


class SplunkSettings(SplunkConnection):
    """Envoi des événements par HEC."""

    # En HTTP, le jeton circulerait en clair.
    hec_url: HttpsUrl = HttpUrl("https://splunk:8088")
    hec_token: SecretStr = Field(min_length=16)
    index: str = Field(default="mcp_security", pattern=r"^mcp_[a-z_]{1,40}$")
    source: str = Field(default="mcp-sentinel", pattern=r"^[\w.:-]{1,64}$")


class ReaderSettings(SplunkConnection):
    """Lecture des alertes par l'API REST."""

    rest_url: HttpsUrl = HttpUrl("https://splunk:8089")
    reader_user: str = "sentinel_reader"
    reader_password: SecretStr = Field(min_length=16)


class ConsoleSplunkSettings(SplunkConnection):
    """Recherches de la console, avec un compte qui lit les index du projet et rien d'autre."""

    rest_url: HttpsUrl = HttpUrl("https://splunk:8089")
    hec_url: HttpsUrl = HttpUrl("https://splunk:8088")
    console_user: str = "sentinel_console"
    console_password: SecretStr = Field(min_length=16)


class ShipperSettings(Settings):
    """L'expéditeur a son propre rôle : il lit le journal et y note les accusés de réception."""

    database_user: str = "sentinel_shipper"


def load_shipper_settings(
    secrets_dir: Path = DOCKER_SECRETS_DIR,
) -> tuple[ShipperSettings, SplunkSettings]:
    secrets = secrets_dir if secrets_dir.is_dir() else None
    return ShipperSettings(_secrets_dir=secrets), SplunkSettings(_secrets_dir=secrets)


class ReceiverSettings(Settings):
    """Le récepteur a son propre rôle : il ajoute des alertes, sans pouvoir en effacer."""

    database_user: str = "sentinel_alerts"


def load_receiver_settings(
    secrets_dir: Path = DOCKER_SECRETS_DIR,
) -> tuple[ReceiverSettings, ReaderSettings]:
    secrets = secrets_dir if secrets_dir.is_dir() else None
    return ReceiverSettings(_secrets_dir=secrets), ReaderSettings(_secrets_dir=secrets)
