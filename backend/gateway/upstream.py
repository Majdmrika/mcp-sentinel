"""Client MCP vers le serveur protégé. Aucun identifiant de l'agent n'y est transmis."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import anyio
import httpx2
from mcp.client import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.server import MCPServer
from mcp.types import CallToolResult, Implementation, Tool
from mcp.types.version import LATEST_MODERN_VERSION

from backend.gateway import VERSION

TIMEOUT_SECONDS = 10.0
MAX_PAGES = 10


class UpstreamError(Exception):
    """Le serveur protégé n'a pas répondu correctement."""


class UpstreamTimeoutError(UpstreamError):
    """Le serveur protégé n'a pas répondu à temps."""


class Upstream:
    def __init__(self, target: str | MCPServer, timeout: float = TIMEOUT_SECONDS) -> None:
        self._target = target
        self._timeout = timeout
        # Préparé une fois : le refaire à chaque échange coûtait plus cher que l'appel lui-même.
        self._tls = httpx2.create_ssl_context()

    @asynccontextmanager
    async def _link(self, url: str) -> AsyncIterator[Any]:
        """Un client neuf par échange : ni cookie ni connexion ne passe d'un agent à l'autre."""
        # Le délai de _session couvre tout l'échange.
        async with (
            httpx2.AsyncClient(verify=self._tls, timeout=None) as http,
            streamable_http_client(url, http_client=http) as streams,
        ):
            yield streams

    @asynccontextmanager
    async def _session(self) -> AsyncIterator[Client]:
        client = Client(
            self._link(self._target) if isinstance(self._target, str) else self._target,
            client_info=Implementation(name="mcp-sentinel-gateway", version=VERSION),
            cache=None,
            # Version fixée : ni négociation à chaque appel, ni repli vers l'ancien protocole.
            mode=LATEST_MODERN_VERSION,
        )
        try:
            with anyio.fail_after(self._timeout):
                async with client as session:
                    yield session
        except TimeoutError as exc:
            raise UpstreamTimeoutError(f"aucune réponse en {self._timeout:g} s") from exc
        except Exception as exc:
            raise UpstreamError(f"échec de la liaison : {type(exc).__name__}") from exc

    async def definitions(self) -> list[Tool]:
        """Outils annoncés en ce moment par le serveur."""
        tools: list[Tool] = []
        cursor: str | None = None
        async with self._session() as session:
            for _ in range(MAX_PAGES):
                page = await session.list_tools(cursor=cursor)
                tools.extend(page.tools)
                cursor = page.next_cursor
                if cursor is None:
                    return tools
        raise UpstreamError("liste d'outils sans fin")

    async def call(self, name: str, arguments: dict[str, Any]) -> CallToolResult:
        async with self._session() as session:
            return await session.call_tool(name, arguments)
