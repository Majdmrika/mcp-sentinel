"""État de chaque service, d'après ce qu'il a lui-même écrit dans la base.

Un service arrêté ne le dit pas : c'est l'âge de son dernier signe de vie qui le trahit, avec le
même délai que la règle MCP-019 (trois battements manqués).
"""

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Literal

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncConnection

from backend.database.models import DeliveryStatus, OutboxEvent
from backend.gateway.events import EventType
from backend.services.heartbeat import BEAT_SECONDS

SILENCE = timedelta(seconds=3 * BEAT_SECONDS)
# Au-delà, un service qui n'a pas battu est simplement donné pour muet.
REMEMBERED = timedelta(days=1)

State = Literal["up", "degraded", "down"]


@dataclass(frozen=True, slots=True)
class Component:
    name: str
    state: State
    detail: str | None = None
    # Dernier signe de vie connu, quand le service en laisse.
    seen_at: datetime | None = None


async def beats(connection: AsyncConnection) -> dict[str, Component]:
    """Services qui battent : la passerelle, le récepteur d'alertes et la console."""
    component = OutboxEvent.payload["source_component"].astext
    rows = await connection.execute(
        select(component, func.max(OutboxEvent.recorded_at), func.now())
        .where(
            OutboxEvent.payload["event_type"].astext == EventType.HEARTBEAT,
            OutboxEvent.recorded_at > func.now() - REMEMBERED,
        )
        .group_by(component)
    )
    return {name: _by_age(name, at, now) for name, at, now in rows}


def _by_age(name: str, at: datetime, now: datetime) -> Component:
    if now - at <= SILENCE:
        return Component(name, "up", seen_at=at)
    return Component(name, "down", "ne donne plus signe de vie", at)


async def shipper(connection: AsyncConnection) -> Component:
    """Envoi vers Splunk. Son état écrit ne suffit pas : arrêté net, il resterait « en cours »."""
    waiting = select(func.min(OutboxEvent.recorded_at)).where(
        OutboxEvent.delivered_at.is_(None), OutboxEvent.rejected_at.is_(None)
    )
    status, oldest, now = (
        (await connection.execute(select(DeliveryStatus))).one(),
        await connection.scalar(waiting),
        await connection.scalar(select(func.now())),
    )
    seen = status.last_delivery_at
    if status.state == "stopped":
        return Component("shipper", "down", seen_at=seen)
    if status.state != "delivering":
        return Component("shipper", "degraded", status.detail or "nouvel essai en cours", seen)
    if oldest is not None and now is not None and now - oldest > SILENCE:
        return Component("shipper", "down", "des événements attendent sans être envoyés", seen)
    return Component("shipper", "up", seen_at=seen)
