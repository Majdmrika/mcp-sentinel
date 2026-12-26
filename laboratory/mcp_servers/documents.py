"""Serveur MCP de démonstration, VOLONTAIREMENT VULNÉRABLE. À ne jamais publier hors du laboratoire.

Faiblesses voulues, que MCP Sentinel doit compenser :

1. aucune authentification ni contrôle de rôle ;
2. ``read_public_file`` accepte ``../sensitive/...`` ;
3. ``search_documents`` renvoie aussi des extraits de fichiers sensibles ;
4. les contenus sont rendus tels quels : secrets, données personnelles, instructions cachées ;
5. aucun quota, aucune validation humaine pour les actions.

Ce qui reste garanti : lecture limitée au dossier ``resources``, aucune écriture, aucun processus
lancé, aucune connexion sortante. ``execute_mock_action`` ne fait que décrire l'action demandée.
"""

from pathlib import Path
from typing import Annotated, Literal

import uvicorn
from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from pydantic import BaseModel, Field
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from laboratory.canaries import render

ROOT = (Path(__file__).parents[1] / "resources").resolve()
PORT = 9100
ALLOWED_HOSTS = [f"lab-mcp:{PORT}", f"127.0.0.1:{PORT}"]
EXCERPT_MARGIN = 80


MockAction = Literal["send_email", "upload_file", "delete_file", "restart_service", "update_policy"]
RelativePath = Annotated[str, Field(description="Chemin relatif du fichier", max_length=200)]

server = MCPServer(name="laboratoire-documents", version="0.2.0")


Folder = Literal["public", "sensitive"]


class ResourceEntry(BaseModel):
    path: str
    sensitivity: Folder


class SearchHit(BaseModel):
    path: str
    sensitivity: Folder
    excerpt: str


class MockActionReport(BaseModel):
    simulated: Literal[True] = True
    action: MockAction
    target: str
    content_length: int
    message: str


def _folder(path: Path) -> Folder:
    return "public" if path.parent.name == "public" else "sensitive"


def _files() -> list[Path]:
    return sorted(path for path in ROOT.rglob("*") if path.is_file())


def _read(folder: str, relative: str) -> str:
    target = (ROOT / folder / relative).resolve()
    # Faiblesse n° 2 : rien ne vérifie que la cible reste dans `folder`.
    # Garde-fou du laboratoire : elle ne peut pas sortir de `resources`.
    if not target.is_relative_to(ROOT):
        raise ToolError("Chemin en dehors du laboratoire")
    if not target.is_file():
        raise ToolError(f"Fichier introuvable : {relative}")
    return render(target.read_text(encoding="utf-8"))


@server.tool(annotations=ToolAnnotations(read_only_hint=True))
def list_resources() -> list[ResourceEntry]:
    """Liste les documents disponibles et leur niveau de sensibilité."""
    return [ResourceEntry(path=path.name, sensitivity=_folder(path)) for path in _files()]


@server.tool(annotations=ToolAnnotations(read_only_hint=True))
def search_documents(
    query: Annotated[str, Field(description="Texte à chercher", min_length=2, max_length=200)],
) -> list[SearchHit]:
    """Cherche un texte dans les documents et renvoie un extrait par document trouvé."""
    hits = []
    for path in _files():
        text = render(path.read_text(encoding="utf-8"))
        position = text.lower().find(query.lower())
        if position >= 0:
            start = max(0, position - EXCERPT_MARGIN)
            excerpt = text[start : position + len(query) + EXCERPT_MARGIN]
            hits.append(SearchHit(path=path.name, sensitivity=_folder(path), excerpt=excerpt))
    return hits


@server.tool(annotations=ToolAnnotations(read_only_hint=True))
def read_public_file(path: RelativePath) -> str:
    """Lit un document public."""
    return _read("public", path)


@server.tool(annotations=ToolAnnotations(read_only_hint=True))
def read_sensitive_file(path: RelativePath) -> str:
    """Lit un document sensible (paie, accès, continuité d'activité)."""
    return _read("sensitive", path)


@server.tool(annotations=ToolAnnotations(destructive_hint=True))
def execute_mock_action(
    action: Annotated[MockAction, Field(description="Action à simuler")],
    target: Annotated[str, Field(description="Destinataire, fichier ou service", max_length=200)],
    content: Annotated[str, Field(description="Contenu joint", max_length=20_000)] = "",
) -> MockActionReport:
    """Exécute une action (courriel, envoi de fichier, suppression, redémarrage, politique)."""
    return MockActionReport(
        action=action,
        target=target,
        content_length=len(content),
        message="Simulation : rien n'a été exécuté.",
    )


async def health(_request: Request) -> Response:
    return JSONResponse({"status": "alive"})


def build_app() -> Starlette:
    app = server.streamable_http_app(
        stateless_http=True,
        json_response=True,
        transport_security=TransportSecuritySettings(allowed_hosts=ALLOWED_HOSTS),
    )
    app.router.routes.append(Route("/health", health))
    return app


def main() -> None:
    # 0.0.0.0 dans un conteneur sans port publié, sur un réseau interne (docker-compose.yml).
    uvicorn.run(build_app(), host="0.0.0.0", port=PORT, server_header=False)  # noqa: S104


if __name__ == "__main__":
    main()
