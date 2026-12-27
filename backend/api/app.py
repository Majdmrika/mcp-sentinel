"""API de la console, et interface construite. Le navigateur ne parle à aucun autre service."""

import logging
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

import asyncpg  # type: ignore[import-untyped]
import httpx2
from fastapi import FastAPI, HTTPException, Request, Response, status
from fastapi.responses import FileResponse, JSONResponse
from sqlalchemy.exc import DBAPIError
from starlette.middleware.trustedhost import TrustedHostMiddleware

from backend.api import (
    administration,
    alerts,
    events,
    health,
    incidents,
    investigation,
    monitoring,
    overview,
    policies,
    reports,
    session,
    splunk,
    stream,
    threats,
)
from backend.api.config import ConsoleSettings, load_console_settings
from backend.api.security import BrowserProtection
from backend.database.engine import build_engine, expected_revision
from backend.gateway.catalog import load_catalog
from backend.gateway.inventory import load_inventory
from backend.gateway.limits import SlidingWindow
from backend.integrations.atlas.catalogue import load_catalogue
from backend.integrations.splunk.config import ConsoleSplunkSettings
from backend.integrations.splunk.reader import SplunkUnavailableError
from backend.integrations.splunk.search import SplunkSearch
from backend.policy_engine.opa import PolicyEngine, PolicyUnavailableError
from backend.services.changes import Changes, following
from backend.services.governance import GovernanceError
from backend.services.heartbeat import beating
from backend.services.incidents import IncidentError, load_criteria, without_secrets

ROUTERS = (
    health,
    session,
    overview,
    alerts,
    events,
    monitoring,
    threats,
    incidents,
    investigation,
    policies,
    splunk,
    reports,
    administration,
    stream,
)
GATEWAY_TIMEOUT_SECONDS = 3.0

logger = logging.getLogger(__name__)


def _answer(
    code: int, message: Callable[[Exception], str]
) -> Callable[[Request, Exception], Awaitable[Response]]:
    async def handler(_: Request, error: Exception) -> Response:
        return JSONResponse({"detail": message(error)}, status_code=code)

    return handler


async def _without_database(_: Request, error: Exception) -> Response:
    """Base arrêtée, en train de démarrer, ou liaison coupée. Toute autre erreur en reste une."""
    of_a_file = isinstance(error, OSError) and error.filename is not None
    if of_a_file or (isinstance(error, DBAPIError) and not error.connection_invalidated):
        raise error
    logger.error("PostgreSQL ne répond pas : %s", type(error).__name__)
    return JSONResponse(
        {"detail": "PostgreSQL ne répond pas"}, status_code=status.HTTP_503_SERVICE_UNAVAILABLE
    )


def create_app(
    settings: ConsoleSettings | None = None,
    splunk_settings: ConsoleSplunkSettings | None = None,
    transport: httpx2.AsyncBaseTransport | None = None,
) -> FastAPI:
    """``transport`` remplace, dans les tests, la liaison avec Splunk, OPA et la passerelle."""
    if settings is None or splunk_settings is None:
        settings, splunk_settings = load_console_settings()
    config, splunk_config = settings, splunk_settings

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        app.state.engine = build_engine(config)
        app.state.expected_revision = expected_revision()
        app.state.policies = PolicyEngine(config.opa_url, transport=transport)
        app.state.http = httpx2.AsyncClient(
            timeout=GATEWAY_TIMEOUT_SECONDS, transport=transport, trust_env=False
        )
        try:
            async with (
                SplunkSearch(splunk_config, transport) as search,
                beating(app.state.engine, "console", config.environment),
                following(app.state.changes, app.state.engine),
            ):
                app.state.splunk = search
                yield
        finally:
            await app.state.http.aclose()
            await app.state.policies.close()
            await app.state.engine.dispose()

    app = FastAPI(
        title="MCP Sentinel",
        lifespan=lifespan,
        openapi_url="/api/openapi.json" if settings.environment != "production" else None,
        # La page d'aide de FastAPI charge des scripts d'un autre site : voir API_DOCUMENTATION.md.
        docs_url=None,
        redoc_url=None,
    )
    app.state.settings = settings
    app.state.attempts = SlidingWindow()
    app.state.changes = Changes()
    # Flux ouverts par chaque personne.
    app.state.streams = {}
    app.state.criteria = load_criteria()
    app.state.catalogue = load_catalogue()
    app.state.catalog = load_catalog(settings.catalog_file)
    app.state.inventory = load_inventory(settings.tools_file)
    # Les détecteurs mettent plusieurs secondes à se charger : à la première note enregistrée,
    # la console ne répondrait plus à personne.
    without_secrets("démarrage")

    app.add_middleware(BrowserProtection)
    # Un site web malveillant peut viser un service local par DNS rebinding :
    # seuls les noms d'hôte attendus sont acceptés.
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=list(settings.allowed_hosts))
    for refused in (IncidentError, GovernanceError):
        app.add_exception_handler(refused, _answer(status.HTTP_409_CONFLICT, str))
    app.add_exception_handler(
        SplunkUnavailableError,
        _answer(status.HTTP_503_SERVICE_UNAVAILABLE, lambda e: f"Splunk ne répond pas : {e}"),
    )
    app.add_exception_handler(
        PolicyUnavailableError,
        _answer(status.HTTP_503_SERVICE_UNAVAILABLE, lambda e: f"OPA ne répond pas : {e}"),
    )
    for lost in (
        OSError,
        asyncpg.CannotConnectNowError,
        asyncpg.PostgresConnectionError,
        DBAPIError,
    ):
        app.add_exception_handler(lost, _without_database)
    for module in ROUTERS:
        app.include_router(module.router)
    _serve_interface(app, settings)
    return app


def _serve_interface(app: FastAPI, settings: ConsoleSettings) -> None:
    """Fichiers construits par Vite. Toute autre adresse est une page de l'interface."""
    root = settings.interface_dir
    index = root / "index.html"
    if not index.is_file():
        return
    files = {path.relative_to(root).as_posix(): path for path in root.rglob("*") if path.is_file()}

    @app.get("/{path:path}", include_in_schema=False)
    async def interface(path: str) -> FileResponse:
        if path.startswith("api/"):
            raise HTTPException(status.HTTP_404_NOT_FOUND, "adresse inconnue")
        # Liste établie au démarrage : aucun chemin demandé n'est ouvert directement.
        found = files.get(path)
        if found is None or found == index:
            return FileResponse(index, headers={"Cache-Control": "no-cache"})
        # Vite met une empreinte du contenu dans le nom de ces fichiers.
        lasting = path.startswith("assets/")
        kept = "public, max-age=31536000, immutable" if lasting else "no-cache"
        return FileResponse(found, headers={"Cache-Control": kept})
