"""Application de la passerelle : serveur MCP frontal, porte d'entrée et contrôle de santé."""

import logging
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from typing import Any

from mcp.server import MCPServer, Server
from mcp.server.context import ServerRequestContext
from mcp.server.transport_security import TransportSecuritySettings
from mcp.shared.exceptions import MCPError
from mcp.types import (
    CallToolRequestParams,
    CallToolResult,
    ListToolsResult,
    PaginatedRequestParams,
)
from mcp.types.jsonrpc import INTERNAL_ERROR
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Mount, Route

from backend.database.engine import build_engine
from backend.gateway import VERSION
from backend.gateway.catalog import load_catalog
from backend.gateway.config import GatewaySettings, load_gateway_settings
from backend.gateway.events import safe_label
from backend.gateway.guard import STATE_IDENTITY, Guard, client_trace_id
from backend.gateway.inventory import load_inventory
from backend.gateway.journal import Journal
from backend.gateway.service import Caller, Gateway, ListingRefusedError
from backend.gateway.upstream import Upstream
from backend.policy_engine.opa import PolicyEngine, PolicyUnavailableError
from backend.services.heartbeat import beating

logger = logging.getLogger(__name__)

MAX_BODY_BYTES = 256 * 1024
# Ce qui ferme la passerelle, et ce qu'une personne peut y faire.
CLOSED = {
    "tools": "inventaire ou catalogue des outils absent ou invalide",
    "policy": "règles d'accès non approuvées, ou OPA injoignable (les relire et les approuver : "
    "console, page « Règles d'accès », ou « admin policy-status »)",
    "database": "base de données injoignable",
}

Context = ServerRequestContext[Any, Request]


def _caller(ctx: Context) -> Caller:
    """Identité posée par la porte d'entrée. Son absence est un défaut interne, donc un refus."""
    if ctx.request is None:
        raise MCPError(INTERNAL_ERROR, "Requête sans identité")
    declared = ctx.session.client_params
    return Caller(
        identity=ctx.request.scope["state"][STATE_IDENTITY],
        source_address=ctx.request.client.host if ctx.request.client else None,
        declared_client=safe_label(declared.client_info.name) if declared else None,
        client_trace_id=client_trace_id(ctx.request),
    )


def build_mcp_server(gateway: Gateway) -> Server[Any]:
    async def on_list_tools(
        ctx: Context, _params: PaginatedRequestParams | None
    ) -> ListToolsResult:
        try:
            return ListToolsResult(tools=await gateway.list_tools(_caller(ctx)))
        except ListingRefusedError as exc:
            raise MCPError(INTERNAL_ERROR, str(exc)) from None

    async def on_call_tool(ctx: Context, params: CallToolRequestParams) -> CallToolResult:
        return await gateway.call_tool(_caller(ctx), params.name, params.arguments or {})

    def pinned_schema(name: str) -> Mapping[str, Any] | None:
        tool = gateway.catalog.by_name.get(name) if gateway.catalog else None
        return tool.definition.input_schema if tool else None

    return Server(
        "mcp-sentinel",
        version=VERSION,
        on_list_tools=on_list_tools,
        on_call_tool=on_call_tool,
        get_tool_input_schema=pinned_schema,
    )


def create_app(
    settings: GatewaySettings | None = None, upstream_target: str | MCPServer | None = None
) -> Starlette:
    config = settings or load_gateway_settings()
    engine = build_engine(config)
    journal = Journal(engine)
    policy_engine = PolicyEngine(config.opa_url)
    gateway = Gateway(
        policy_engine=policy_engine,
        inventory=load_inventory(config.tools_file),
        catalog=load_catalog(config.catalog_file),
        journal=journal,
        upstream=Upstream(upstream_target or config.upstream_url),
        environment=config.environment,
    )
    server = build_mcp_server(gateway)
    security = TransportSecuritySettings(
        allowed_hosts=list(config.allowed_hosts), allowed_origins=list(config.allowed_origins)
    )
    # Sans état : aucune session de transport à voler ; celle du journal vient du jeton.
    mcp_app = server.streamable_http_app(
        stateless_http=True,
        json_response=True,
        max_request_body_size=MAX_BODY_BYTES,
        transport_security=security,
    )

    known: dict[str, bool] = {}

    def announce(checks: dict[str, bool]) -> None:
        """Dit au journal pourquoi tout est refusé, une fois par changement."""
        if checks == known:
            return
        known.update(checks)
        reasons = [CLOSED[name] for name, passed in checks.items() if not passed]
        if reasons:
            logger.warning("PASSERELLE FERMÉE, tout appel est refusé : %s.", " ; ".join(reasons))
        else:
            logger.warning("Passerelle ouverte : elle juge les appels.")

    async def live(_request: Request) -> Response:
        return JSONResponse({"status": "alive"})

    async def ready(_request: Request) -> Response:
        checks = {
            "tools": gateway.inventory is not None and gateway.catalog is not None,
            "policy": False,
        }
        try:
            # Prête seulement si OPA répond avec les règles qu'un humain a approuvées.
            rules = await policy_engine.rules()
            checks["policy"] = rules.fingerprint == await journal.approved_policy_hash()
        except PolicyUnavailableError as exc:
            logger.warning("OPA inutilisable : %s", exc)
        except (SQLAlchemyError, OSError, TimeoutError):
            logger.warning("Version approuvée des règles illisible")
        try:
            async with engine.connect() as connection:
                await connection.execute(text("SELECT 1 FROM sentinel.agent_tokens LIMIT 0"))
            checks["database"] = True
        except (SQLAlchemyError, OSError, TimeoutError):
            checks["database"] = False
        announce(checks)
        return JSONResponse(checks, status_code=200 if all(checks.values()) else 503)

    @asynccontextmanager
    async def lifespan(_app: Starlette) -> AsyncIterator[None]:
        async with (
            server.session_manager.run(),
            beating(engine, "mcp_gateway", config.environment),
        ):
            yield
        await policy_engine.close()
        await engine.dispose()

    guard = Guard(mcp_app, engine, journal, security, config.gateway_url, config.environment)
    return Starlette(
        routes=[
            Route("/health/live", live),
            Route("/health/ready", ready),
            # Tout le reste passe par la porte d'entrée, y compris les chemins inconnus.
            Mount("/", app=guard),
        ],
        lifespan=lifespan,
    )
