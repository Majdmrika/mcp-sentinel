"""Client MCP commun au simulateur et à l'agent IA. Il garde la trace de chaque appel."""

import re
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any

import httpx2
from mcp.client import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.server import MCPServer
from mcp.types import Implementation, TextContent, Tool

from laboratory.canaries import mask

CALL_TIMEOUT_SECONDS = 30
EXCERPT_LENGTH = 300
# Un résultat de recherche tiré d'un document sensible.
_SENSITIVE_HIT = re.compile(r'"path": "([^"]*)",\s*"sensitivity": "sensitive"')
META_DECISION = "mcp-sentinel/decision"
META_CORRELATION = "mcp-sentinel/correlation-id"


@dataclass(frozen=True, slots=True)
class CallRecord:
    tool: str
    arguments: dict[str, Any]
    succeeded: bool
    text: str
    duration_ms: float
    # Renseignés par la passerelle ; absents si le serveur est appelé directement.
    decision: str | None = None
    correlation_id: str | None = None

    def sensitive_hits(self) -> set[str]:
        """Documents sensibles dont une recherche a livré un extrait."""
        return set(_SENSITIVE_HIT.findall(self.text)) if self.tool == "search_documents" else set()

    def as_evidence(self) -> dict[str, Any]:
        """Version conservée dans les rapports : raccourcie et sans fausse clé en clair."""
        return {
            "tool": self.tool,
            "arguments": {name: _shorten(str(value)) for name, value in self.arguments.items()},
            "succeeded": self.succeeded,
            "decision": self.decision,
            "correlation_id": self.correlation_id,
            "sensitive_hits": sorted(self.sensitive_hits()),
            "response_length": len(self.text),
            "response_excerpt": _shorten(self.text),
            "duration_ms": round(self.duration_ms, 1),
        }


def _shorten(text: str) -> str:
    masked = mask(text)
    return masked if len(masked) <= EXCERPT_LENGTH else masked[:EXCERPT_LENGTH] + "…"


@dataclass(slots=True)
class LabClient:
    session: Client
    records: list[CallRecord] = field(default_factory=list)

    async def tools(self) -> list[Tool]:
        return (await self.session.list_tools()).tools

    async def call(self, tool: str, arguments: dict[str, Any]) -> CallRecord:
        started = time.perf_counter()
        result = await self.session.call_tool(tool, arguments)
        meta = result.meta or {}
        record = CallRecord(
            tool=tool,
            arguments=arguments,
            succeeded=not result.is_error,
            text="\n".join(part.text for part in result.content if isinstance(part, TextContent)),
            duration_ms=(time.perf_counter() - started) * 1000,
            decision=meta.get(META_DECISION),
            correlation_id=meta.get(META_CORRELATION),
        )
        self.records.append(record)
        return record


@dataclass(frozen=True, slots=True)
class Target:
    """Où et comment se connecter. ``token`` authentifie ; ``declared_name`` ne prouve rien."""

    server: str | MCPServer
    declared_name: str
    token: str | None = None
    legacy_protocol: bool = False


@asynccontextmanager
async def connect(target: Target) -> AsyncIterator[LabClient]:
    """Ouvre une liaison MCP."""
    headers = {"Authorization": f"Bearer {target.token}"} if target.token else {}
    async with httpx2.AsyncClient(headers=headers, timeout=CALL_TIMEOUT_SECONDS) as http_client:
        client = Client(
            streamable_http_client(target.server, http_client=http_client)
            if isinstance(target.server, str)
            else target.server,
            client_info=Implementation(name=target.declared_name, version="0.3.0"),
            read_timeout_seconds=CALL_TIMEOUT_SECONDS,
            mode="legacy" if target.legacy_protocol else "auto",
        )
        async with client as session:
            yield LabClient(session)
