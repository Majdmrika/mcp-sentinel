"""Enquête libre : appels et alertes d'un agent, d'une personne, d'un outil ou d'une session."""

from typing import Annotated, Any

from fastapi import APIRouter, Query
from sqlalchemy import func

from backend.api.alerts import followed, public
from backend.api.security import Engine, Splunk, Viewer
from backend.database.models import SplunkAlert
from backend.services import activity
from backend.services.activity import DURATIONS, CallFilter
from backend.services.paging import read_page

router = APIRouter(prefix="/api/investigation", tags=["investigation"])

MAX_ALERTS = 200


@router.get("")
async def investigation(
    _: Viewer, engine: Engine, splunk: Splunk, wanted: Annotated[CallFilter, Query()]
) -> dict[str, Any]:
    """Ce qui a été demandé et ce que les règles en ont dit, sur la même période."""
    alert = SplunkAlert
    found = followed().where(alert.last_seen > func.now() - DURATIONS[wanted.period])
    for column, value in (
        (alert.agents, wanted.agent),
        (alert.users, wanted.user),
        (alert.tools, wanted.tool),
        (alert.sessions, wanted.session),
    ):
        if value is not None:
            found = found.where(column.contains([value]))
    async with engine.connect() as connection:
        latest = found.order_by(alert.last_seen.desc(), alert.alert_id)
        page = await read_page(connection, latest, size=MAX_ALERTS)
    return await activity.trace(splunk, wanted.scope()) | {
        "alerts": [public(row) for row in page.rows],
        "alerts_total": page.total,
    }
