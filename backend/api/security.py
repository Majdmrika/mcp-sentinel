"""Qui parle à l'API, et avec quels droits. Une route exige une session, sauf mention contraire."""

from collections.abc import Awaitable, Callable
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncEngine
from starlette.datastructures import MutableHeaders
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from backend.api import refusals
from backend.integrations.splunk.search import SplunkSearch
from backend.policy_engine.opa import PolicyEngine
from backend.services import accounts
from backend.services.accounts import Person, Role
from backend.services.incidents import Author

COOKIE = "mcp_sentinel_session"
# Posé par l'interface sur les demandes qu'elle fait seule, sans geste de la personne.
BACKGROUND = "MCP-Sentinel-Background"
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
MAX_BODY_BYTES = 64 * 1024

HEADERS = {
    # Aucun script, style ou appel venu d'ailleurs, et aucune page ne peut encadrer la console.
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; "
        "frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), geolocation=(), microphone=()",
}


class BrowserProtection:
    """En-têtes de sécurité, et refus des écritures demandées par une autre page web.

    Un port différent change l'origine d'une page, mais pas son « site » : le cookie SameSite ne
    protège donc pas d'une autre application de ce PC. L'en-tête Origin du navigateur, si.
    """

    def __init__(self, app: ASGIApp) -> None:
        self._app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return
        private = scope["path"].startswith("/api/")

        async def protected(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers.update(HEADERS)
                if private:
                    headers["Cache-Control"] = "no-store"
            await send(message)

        request = Request(scope)
        if scope["method"] not in SAFE_METHODS:
            origin = f"{scope['scheme']}://{request.headers.get('host', '')}"
            if request.headers.get("origin") != origin:
                await refusals.record(request, refusals.ORIGIN, await _owner(request))
                await _refuse(403, "demande refusée : origine inattendue")(
                    scope, receive, protected
                )
                return
            # Sans taille annoncée, HTTP n'admet un corps que par morceaux : refusé ici.
            length = request.headers.get("content-length", "0")
            chunked = "transfer-encoding" in request.headers
            if chunked or not length.isdecimal() or int(length) > MAX_BODY_BYTES:
                await _refuse(413, "demande trop longue")(scope, receive, protected)
                return
        await self._app(scope, receive, protected)


async def _owner(request: Request) -> str | None:
    """Personne dont le navigateur a servi à une demande étrangère, si sa session est ouverte."""
    token = request.cookies.get(COOKIE)
    if not token:
        return None
    try:
        async with request.app.state.engine.begin() as connection:
            person = await accounts.person_of(connection, token, background=True)
    except (SQLAlchemyError, OSError):
        return None
    return person.name if person else None


def _refuse(code: int, detail: str) -> JSONResponse:
    return JSONResponse({"detail": detail}, status_code=code)


def engine_of(request: Request) -> AsyncEngine:
    engine: AsyncEngine = request.app.state.engine
    return engine


def splunk_of(request: Request) -> SplunkSearch:
    splunk: SplunkSearch = request.app.state.splunk
    return splunk


def policies_of(request: Request) -> PolicyEngine:
    policies: PolicyEngine = request.app.state.policies
    return policies


Engine = Annotated[AsyncEngine, Depends(engine_of)]
Splunk = Annotated[SplunkSearch, Depends(splunk_of)]
Policies = Annotated[PolicyEngine, Depends(policies_of)]


async def signed_in(request: Request, engine: Engine) -> Person:
    if token := request.cookies.get(COOKIE):
        async with engine.begin() as connection:
            person = await accounts.person_of(
                connection, token, background=BACKGROUND in request.headers
            )
        if person is not None:
            return person
    raise HTTPException(status.HTTP_401_UNAUTHORIZED, "connexion requise")


async def watching(request: Request) -> Person | None:
    """Personne dont la session est ouverte en ce moment, sans prolonger cette session."""
    token = request.cookies.get(COOKIE)
    if not token:
        return None
    async with engine_of(request).connect() as connection:
        return await accounts.person_of(connection, token, background=True)


async def watcher(person: Annotated[Person | None, Depends(watching)]) -> Person:
    if person is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "connexion requise")
    return person


def at_least(role: Role) -> Callable[[Request, Person], Awaitable[Person]]:
    async def check(request: Request, person: Annotated[Person, Depends(signed_in)]) -> Person:
        if not person.may(role):
            await refusals.record(request, refusals.ROLE, person.name)
            raise HTTPException(status.HTTP_403_FORBIDDEN, "votre rôle ne permet pas cette action")
        return person

    return check


Viewer = Annotated[Person, Depends(signed_in)]
# Le flux d'annonces n'est pas un geste : le navigateur le rouvre seul.
Watcher = Annotated[Person, Depends(watcher)]
Analyst = Annotated[Person, Depends(at_least(Role.ANALYST))]
Admin = Annotated[Person, Depends(at_least(Role.ADMIN))]


def author(request: Request, person: Person) -> Author:
    return Author(person.name, "console", request.app.state.settings.environment)
