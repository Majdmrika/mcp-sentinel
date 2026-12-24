"""Configuration de la passerelle."""

from pathlib import Path

from backend.core.config import DOCKER_SECRETS_DIR, Settings

POLICIES_DIR = Path(__file__).parents[2] / "policies" / "gateway"


class GatewaySettings(Settings):
    """Paramètres propres à la passerelle, en plus de ceux du backend."""

    allowed_hosts: tuple[str, ...] = ("gateway:8100", "127.0.0.1:8100")
    # Les agents ne sont pas des navigateurs : aucune origine web n'est attendue.
    allowed_origins: tuple[str, ...] = ()
    database_user: str = "sentinel_gateway"

    # Audience des jetons : un jeton émis pour une autre adresse est refusé.
    gateway_url: str = "http://gateway:8100/mcp"
    upstream_url: str = "http://lab-mcp:9100/mcp"
    opa_url: str = "http://opa:8181"
    tools_file: Path = POLICIES_DIR / "tools.yaml"
    catalog_file: Path = POLICIES_DIR / "catalog.json"


def load_gateway_settings(secrets_dir: Path = DOCKER_SECRETS_DIR) -> GatewaySettings:
    return GatewaySettings(_secrets_dir=secrets_dir if secrets_dir.is_dir() else None)
