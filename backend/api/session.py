"""Connexion, déconnexion, et ce que l'interface doit savoir de la personne connectée."""

from datetime import timedelta
from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Request, Response, status
from pydantic import BaseModel, ConfigDict, SecretStr, StringConstraints
from sqlalchemy.ext.asyncio import AsyncEngine

from backend.api import refusals
from backend.api.security import COOKIE, Engine, Viewer
from backend.gateway.events import EventType, SecurityEvent
from backend.gateway.journal import append
from backend.services import accounts
from backend.services.accounts import SESSION_LIMIT, Person, Role

router = APIRouter(prefix="/api/session", tags=["session"])

# Par minute. Le mot de passe est tiré au hasard : quelques essais suffisent à se relire.
MAX_ATTEMPTS_PER_ACCOUNT = 5
MAX_ATTEMPTS = 30


class Credentials(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=64)]
    password: SecretStr


class Session(BaseModel):
    name: str
    role: Role
    environment: Literal["development", "test", "production"]
    splunk_web: str


def _session(request: Request, person: Person) -> Session:
    settings = request.app.state.settings
    return Session(
        name=person.name,
        role=person.role,
        environment=settings.environment,
        splunk_web=str(settings.splunk_web_url).rstrip("/"),
    )


@router.get("")
async def current(request: Request, person: Viewer) -> Session:
    """La personne connectée."""
    return _session(request, person)


async def slow_down(request: Request, engine: AsyncEngine, name: str) -> None:
    """Freine les essais de mot de passe, pour un compte et en tout."""
    attempts = request.app.state.attempts
    account = None
    if attempts.accept(("compte", name.casefold()), MAX_ATTEMPTS_PER_ACCOUNT):
        if attempts.accept("tous", MAX_ATTEMPTS):
            return
    # Le nom vient de l'appelant : la base n'est pas interrogée à chaque essai refusé.
    elif attempts.accept("noms cherchés", MAX_ATTEMPTS):
        async with engine.connect() as connection:
            account = await accounts.known_name(connection, name)
    await refusals.record(request, refusals.ATTEMPTS, account)
    raise HTTPException(
        status.HTTP_429_TOO_MANY_REQUESTS,
        "trop d'essais : attendre une minute",
        headers={"Retry-After": "60"},
    )


@router.post("")
async def sign_in(
    request: Request, response: Response, engine: Engine, credentials: Credentials
) -> Session:
    """Ouvre une session. Le jeton reste dans un cookie que les scripts ne peuvent pas lire."""
    await slow_down(request, engine, credentials.name)
    async with engine.connect() as connection:
        attempt = await accounts.verify(
            connection, credentials.name, credentials.password.get_secret_value()
        )
    person = attempt.person
    event = SecurityEvent(
        event_type=EventType.CONSOLE_LOGIN if person else EventType.CONSOLE_LOGIN_FAILED,
        source_component="console",
        environment=request.app.state.settings.environment,
        severity="informational" if person else "medium",
        console_user=attempt.account,
        reason=attempt.refusal,
    )
    async with engine.begin() as connection:
        await append(connection, event)
        token = await accounts.open_session(connection, person) if person else None
    if person is None or token is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "nom ou mot de passe incorrect")
    _set_cookie(request, response, token, SESSION_LIMIT)
    return _session(request, person)


@router.delete("", status_code=status.HTTP_204_NO_CONTENT)
async def sign_out(request: Request, response: Response, engine: Engine) -> None:
    """Ferme la session, y compris dans la base : son jeton ne sert plus à rien."""
    if token := request.cookies.get(COOKIE):
        async with engine.begin() as connection:
            await accounts.close_session(connection, token)
    _set_cookie(request, response, "", timedelta())


def _set_cookie(request: Request, response: Response, value: str, lifetime: timedelta) -> None:
    response.set_cookie(
        COOKIE,
        value,
        max_age=int(lifetime.total_seconds()),
        path="/api",
        httponly=True,
        samesite="strict",
        # Sur 127.0.0.1, sans HTTPS, le cookie ne quitte pas ce PC.
        secure=request.url.scheme == "https",
    )
