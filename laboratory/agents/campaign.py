"""Joue des sessions décrites sur l'entrée standard, sans les juger. Voir tests/validation."""

import asyncio
import json
import os
import sys
from typing import Any

from mcp.server import MCPServer

from laboratory.agents.client import Target, connect
from laboratory.agents.simulator import DEFAULT_SERVER_URL
from laboratory.canaries import mask


async def play(
    session: dict[str, Any], server: str | MCPServer, token: str, pause: float
) -> list[dict[str, Any]]:
    records = []
    async with connect(Target(server, session["declared_name"], token)) as client:
        for call in session["calls"]:
            record = await client.call(call["tool"], call["arguments"])
            records.append(record.as_evidence() | {"leaked": mask(record.text) != record.text})
            await asyncio.sleep(pause)
    return records


async def main() -> None:
    order = json.load(sys.stdin)
    server = os.environ.get("LAB_SERVER_URL", DEFAULT_SERVER_URL)
    played: dict[str, Any] = {}

    async def as_agent(name: str) -> None:
        """Un agent enchaîne ses sessions ; les autres travaillent en même temps."""
        for session in order["sessions"]:
            if session["declared_name"] == name:
                token = order["tokens"][session["id"]]
                played[session["id"]] = await play(session, server, token, order["pause_seconds"])

    await asyncio.gather(
        *map(as_agent, {session["declared_name"] for session in order["sessions"]})
    )
    json.dump(played, sys.stdout, ensure_ascii=False)


if __name__ == "__main__":
    asyncio.run(main())
