"""Porte d'entrée HTTP : hôte, origine, jeton. Rien n'atteint le protocole MCP sans identité."""

import json
import logging
import re
from typing import Any

from mcp.server.transport_security import TransportSecurityMiddleware, TransportSecuritySettings
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncEngine
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from backend.core.verdicts import Decision
from backend.gateway import tokens
from backend.gateway.events import EventType, SecurityEvent, Severity, safe_label
from backend.gateway.journal import Journal
from backend.gateway.limits import SlidingWindow

logger = logging.getLogger(__name__)

STATE_IDENTITY = "sentinel_identity"
# Au-delà, les refus reçoivent une réponse 429 et un seul événement par minute : une rafale de
# requêtes sans jeton ne doit pas pouvoir remplir le journal.
MAX_REJECTIONS_PER_MINUTE = 30
MAX_REQUESTS_PER_MINUTE = 300
_TRACEPARENT = re.compile(r"00-([0-9a-f]{32})-[0-9a-f]{16}-[0-9a-f]{2}")
_MAX_ERROR_BODY = 4096


def client_trace_id(request: Request) -> str | None:
    """Identifiant de trace annoncé par le client. Un indice, jamais notre ``correlation_id``."""
    match = _TRACEPARENT.fullmatch(request.headers.get("traceparent", ""))
    return match[1] if match else None


class Guard:
    def __init__(
        self,
        app: ASGIApp,
        engine: AsyncEngine,
        journal: Journal,
        security: TransportSecuritySettings,
        audience: str,
        environment: str,
    ) -> None:
        self._app = app
        self._engine = engine
        self._journal = journal
        self._security = TransportSecurityMiddleware(security)
        self._audience = audience
        self._environment = environment
        self._window = SlidingWindow()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            raise RuntimeError(f"type de connexion refusé : {scope['type']}")
        request = Request(scope, receive)
        try:
            refused = await self._refuse(request)
        except (SQLAlchemyError, OSError, TimeoutError):
            logger.exception("Requête refusée : base de données indisponible")
            refused = JSONResponse({"error": "service_unavailable"}, status_code=503)
        if refused is not None:
            await refused(scope, receive, send)
            return
        observer = _ErrorObserver(send)
        await self._app(scope, receive, observer)
        if observer.is_error:
            await self._record_protocol_error(request, observer)

    async def _refuse(self, request: Request) -> Response | None:
        """Réponse de refus, ou ``None`` si la requête peut entrer."""
        invalid = await self._security.validate_request(request, is_post=request.method == "POST")
        if invalid is not None:
            return await self._reject(
                request, EventType.REQUEST_REJECTED, "untrusted_request", invalid
            )
        presented = request.headers.getlist("authorization")
        scheme, _, token = (presented[0] if len(presented) == 1 else "").partition(" ")
        if scheme.lower() != "bearer" or not token:
            outcome: tokens.Identity | tokens.Refusal = tokens.Refusal("missing_token")
        else:
            outcome = await tokens.verify(self._engine, token, self._audience)
        if isinstance(outcome, tokens.Refusal):
            return await self._reject(
                request,
                EventType.AUTHENTICATION_FAILED,
                outcome.reason,
                JSONResponse(
                    {"error": "invalid_token"},
                    status_code=401,
                    headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
                ),
                outcome.identity,
            )
        if not self._window.accept(outcome.token_id, MAX_REQUESTS_PER_MINUTE):
            return await self._throttle(request, outcome.token_id, outcome)
        if request.method != "POST":
            # Chaque échange tient dans une requête : aucun flux n'a à rester ouvert.
            return await self._reject(
                request,
                EventType.REQUEST_REJECTED,
                "method_not_allowed",
                JSONResponse({"error": "method_not_allowed"}, 405, {"Allow": "POST"}),
                outcome,
            )
        request.scope.setdefault("state", {})[STATE_IDENTITY] = outcome
        return None

    async def _reject(
        self,
        request: Request,
        event_type: EventType,
        reason: str,
        response: Response,
        identity: tokens.Identity | None = None,
    ) -> Response:
        source = request.client.host if request.client else None
        if not self._window.accept(("rejected", source), MAX_REJECTIONS_PER_MINUTE):
            return await self._throttle(request, ("rejected", source), identity)
        severity: Severity = "medium" if event_type is EventType.AUTHENTICATION_FAILED else "low"
        await self._journal.record(
            self._event(
                request,
                event_type,
                identity,
                severity=severity,
                reason=reason,
                http_status=response.status_code,
                attack_type="authentication_anomaly"
                if event_type is EventType.AUTHENTICATION_FAILED
                else None,
            )
        )
        return response

    async def _throttle(
        self, request: Request, key: object, identity: tokens.Identity | None
    ) -> Response:
        if self._window.accept(("throttled", str(key)), 1):
            await self._journal.record(
                self._event(
                    request,
                    EventType.REQUESTS_THROTTLED,
                    identity,
                    severity="high",
                    reason="too_many_requests",
                    attack_type="excessive_calls",
                    http_status=429,
                )
            )
        return JSONResponse(
            {"error": "too_many_requests"}, status_code=429, headers={"Retry-After": "60"}
        )

    async def _record_protocol_error(self, request: Request, observer: "_ErrorObserver") -> None:
        """Journalise ce que le SDK a refusé lui-même, par exemple des en-têtes contradictoires."""
        identity: tokens.Identity = request.scope["state"][STATE_IDENTITY]
        if not self._window.accept(("protocol", identity.token_id), MAX_REJECTIONS_PER_MINUTE):
            return
        try:
            await self._journal.record(
                self._event(
                    request,
                    EventType.REQUEST_REJECTED,
                    identity,
                    severity="low",
                    reason="protocol_error",
                    http_status=observer.status,
                    error_code=observer.error_code,
                )
            )
        except (SQLAlchemyError, OSError, TimeoutError):
            # La requête est déjà refusée : seul l'événement manque.
            logger.exception("Refus du protocole non journalisé")

    def _event(
        self,
        request: Request,
        event_type: EventType,
        identity: tokens.Identity | None,
        **fields: Any,
    ) -> SecurityEvent:
        return SecurityEvent(
            event_type=event_type,
            environment=self._environment,
            decision=Decision.DENY,
            decision_source="gateway_transport",
            agent_id=identity.agent_id if identity else None,
            user_id=identity.user_id if identity else None,
            token_id=identity.token_id if identity else None,
            source_address=request.client.host if request.client else None,
            client_trace_id=client_trace_id(request),
            tool_name=safe_label(request.headers.get("mcp-name")),
            **fields,
        )


class _ErrorObserver:
    """Laisse passer la réponse en notant son statut et son éventuel code d'erreur JSON-RPC."""

    def __init__(self, send: Send) -> None:
        self._send = send
        self._body = b""
        self.status = 0

    async def __call__(self, message: Message) -> None:
        if message["type"] == "http.response.start":
            self.status = message["status"]
        elif message["type"] == "http.response.body" and len(self._body) <= _MAX_ERROR_BODY:
            self._body += message.get("body", b"")[: _MAX_ERROR_BODY + 1]
        await self._send(message)

    @property
    def error_code(self) -> int | None:
        if len(self._body) > _MAX_ERROR_BODY:
            return None
        try:
            code = json.loads(self._body)["error"]["code"]
        except (ValueError, KeyError, TypeError):
            return None
        return code if isinstance(code, int) else None

    @property
    def is_error(self) -> bool:
        return self.status >= 400 or self.error_code is not None
