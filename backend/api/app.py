"""Application FastAPI du backend."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from starlette.middleware.trustedhost import TrustedHostMiddleware

from backend.api.health import router as health_router
from backend.core.config import Settings, load_settings
from backend.database.engine import build_engine, expected_revision


def create_app(settings: Settings | None = None) -> FastAPI:
    config = settings or load_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        app.state.engine = build_engine(config)
        app.state.expected_revision = expected_revision()
        try:
            yield
        finally:
            await app.state.engine.dispose()

    expose_docs = config.environment != "production"
    app = FastAPI(
        title="MCP Sentinel",
        lifespan=lifespan,
        openapi_url="/api/openapi.json" if expose_docs else None,
        docs_url="/api/docs" if expose_docs else None,
        redoc_url=None,
    )
    # Un site web malveillant peut viser un service local par DNS rebinding :
    # seuls les noms d'hôte attendus sont acceptés.
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=list(config.allowed_hosts))
    app.include_router(health_router)
    return app
