"""Vue d'ensemble : ce qui demande une action, puis l'activité récente."""

import asyncio
from typing import Any

from fastapi import APIRouter, Request

from backend.api.monitoring import gateway_state
from backend.api.security import Engine, Splunk, Viewer
from backend.services import activity, incidents, statistics
from backend.services.activity import Period

router = APIRouter(prefix="/api/overview", tags=["overview"])

SHOWN = 6


@router.get("")
async def summary(
    request: Request, _: Viewer, engine: Engine, period: Period = "24h"
) -> dict[str, Any]:
    """Incidents, alertes et demandes en attente, lus dans PostgreSQL."""
    async with engine.connect() as connection:
        first = await incidents.listing(connection, size=SHOWN)
        return {
            "waiting": await statistics.waiting(connection),
            "open_incidents": await statistics.open_incidents(connection),
            "alerts": await statistics.alerts_by_severity(connection, period),
            "first_incidents": [dict(row) for row in first.rows],
            "gateway": await gateway_state(request),
        }


@router.get("/activity")
async def decisions(_: Viewer, splunk: Splunk, period: Period = "24h") -> dict[str, Any]:
    """Décisions de la passerelle au fil du temps et motifs de refus, mesurés par Splunk."""
    timeline, refusals = await asyncio.gather(
        activity.timeline(splunk, period), activity.refusals(splunk, period)
    )
    return {"timeline": timeline, "refusals": refusals}
