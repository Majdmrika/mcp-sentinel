"""État du backend. Les réponses ne contiennent ni hôte, ni identifiant, ni détail d'erreur."""

from typing import Literal

from fastapi import APIRouter, Request, Response, status
from pydantic import BaseModel

from backend.database.engine import check_database

router = APIRouter(prefix="/api/health", tags=["health"])


class Liveness(BaseModel):
    status: Literal["alive"] = "alive"


class Readiness(BaseModel):
    status: Literal["ready", "not_ready"]
    database: Literal["ok", "unreachable"]
    migrations: Literal["ok", "outdated", "unknown"]


@router.get("/live")
async def live() -> Liveness:
    """Le processus répond."""
    return Liveness()


@router.get("/ready", responses={status.HTTP_503_SERVICE_UNAVAILABLE: {"model": Readiness}})
async def ready(request: Request, response: Response) -> Readiness:
    """La base est joignable et son schéma est à jour."""
    result = await check_database(request.app.state.engine, request.app.state.expected_revision)
    if not result.ready:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return Readiness(
        status="ready" if result.ready else "not_ready",
        database=result.database,
        migrations=result.migrations,
    )
