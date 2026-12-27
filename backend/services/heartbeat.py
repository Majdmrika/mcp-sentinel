"""Battement : chaque service écrit régulièrement dans le journal qu'il fonctionne encore.

Une panne ne laisse aucune trace d'elle-même. Le battement suit le même chemin que les événements
(base, expéditeur, Splunk) : s'il manque, la règle MCP-019 le remarque et dit quel service s'est tu.
"""

import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Literal

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncEngine

from backend.gateway.events import EventType, SecurityEvent
from backend.gateway.journal import append

logger = logging.getLogger(__name__)

# MCP-019 attend trois battements manqués : changer cette durée oblige à revoir la règle.
BEAT_SECONDS = 300

Component = Literal["mcp_gateway", "alert_receiver", "console"]


async def beat(engine: AsyncEngine, component: Component, environment: str) -> None:
    async with engine.begin() as connection:
        await append(
            connection,
            SecurityEvent(
                event_type=EventType.HEARTBEAT, source_component=component, environment=environment
            ),
        )


async def _beat_forever(engine: AsyncEngine, component: Component, environment: str) -> None:
    while True:
        try:
            await beat(engine, component, environment)
        except (SQLAlchemyError, OSError) as error:
            # Le silence qui en résulte est justement ce que Splunk doit voir.
            logger.warning("Battement non écrit : %s", type(error).__name__)
        await asyncio.sleep(BEAT_SECONDS)


@asynccontextmanager
async def beating(
    engine: AsyncEngine, component: Component, environment: str
) -> AsyncIterator[None]:
    """Fait battre un service tant qu'il est ouvert."""
    task = asyncio.create_task(_beat_forever(engine, component, environment))
    try:
        yield
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
