"""Configuration lue dans l'environnement ou dans les secrets Docker, jamais dans le code."""

from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import URL

DOCKER_SECRETS_DIR = Path("/run/secrets")


class Settings(BaseSettings):
    """Paramètres du backend. Chaque champ correspond à une variable ``SENTINEL_*``."""

    model_config = SettingsConfigDict(
        env_prefix="SENTINEL_",
        frozen=True,
        # Sinon une valeur refusée, donc un mot de passe, serait recopiée dans l'erreur.
        hide_input_in_errors=True,
    )

    environment: Literal["development", "test", "production"] = "production"
    allowed_hosts: tuple[str, ...] = ("127.0.0.1", "localhost")

    database_host: str = "postgres"
    database_port: int = Field(default=5432, ge=1, le=65535)
    database_name: str = "sentinel"
    database_user: str = "sentinel"
    database_password: SecretStr = Field(min_length=16)

    @property
    def database_url(self) -> URL:
        return URL.create(
            drivername="postgresql+asyncpg",
            username=self.database_user,
            password=self.database_password.get_secret_value(),
            host=self.database_host,
            port=self.database_port,
            database=self.database_name,
        )


def load_settings(secrets_dir: Path = DOCKER_SECRETS_DIR) -> Settings:
    """Charge la configuration ; échoue si une valeur obligatoire manque."""
    return Settings(_secrets_dir=secrets_dir if secrets_dir.is_dir() else None)
