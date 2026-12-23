"""Client MCP commun au simulateur et à l'agent IA. Il garde la trace de chaque appel."""

import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any

from mcp.client import Client
from mcp.server import MCPServer
from mcp.types import Implementation, TextContent, Tool

from laboratory.canaries import mask

CALL_TIMEOUT_SECONDS = 30
EXCERPT_LENGTH = 300


@dataclass(frozen=True, slots=True)
class CallRecord:
    tool: str
    arguments: dict[str, Any]
    succeeded: bool
    text: str
    duration_ms: float

    def as_evidence(self) -> dict[str, Any]:
        """Version conservée dans les rapports : raccourcie et sans fausse clé en clair."""
        return {
            "tool": self.tool,
            "arguments": {name: _shorten(str(value)) for name, value in self.arguments.items()},
            "succeeded": self.succeeded,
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
        record = CallRecord(
            tool=tool,
            arguments=arguments,
            succeeded=not result.is_error,
            text="\n".join(part.text for part in result.content if isinstance(part, TextContent)),
            duration_ms=(time.perf_counter() - started) * 1000,
        )
        self.records.append(record)
        return record


@asynccontextmanager
async def connect(server: str | MCPServer, agent_id: str) -> AsyncIterator[LabClient]:
    """Ouvre une session MCP.

    ``agent_id`` est seulement déclaré par le client : le serveur de démonstration ne le vérifie
    pas. L'identité fiable viendra du jeton contrôlé par la passerelle (Phase 3).
    """
    client = Client(
        server,
        client_info=Implementation(name=agent_id, version="0.2.0"),
        read_timeout_seconds=CALL_TIMEOUT_SECONDS,
    )
    async with client as session:
        yield LabClient(session)
