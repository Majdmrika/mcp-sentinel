"""Threat Intelligence : les techniques vues dans les alertes, expliquées par MITRE ATLAS.

Un élément de contexte n'est jamais présenté comme une preuve de compromission.
"""

from datetime import UTC, date, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Query, Request
from sqlalchemy import func, select

from backend.api.security import Engine, Viewer
from backend.database.models import SplunkAlert
from backend.integrations.atlas.catalogue import Catalogue
from backend.services.activity import DURATIONS

router = APIRouter(prefix="/api/threats", tags=["threats"])


@router.get("")
async def techniques(
    request: Request,
    _: Viewer,
    engine: Engine,
    period: Annotated[Literal["24h", "7d", "30d", "all"], Query()] = "30d",
) -> dict[str, Any]:
    """Techniques observées, de la plus fréquente à la plus rare, avec leur contexte."""
    seen = select(
        func.unnest(SplunkAlert.atlas_techniques).label("technique_id"),
        SplunkAlert.alert_id,
        SplunkAlert.rule_id,
        SplunkAlert.last_seen,
    )
    if period != "all":
        seen = seen.where(SplunkAlert.last_seen > func.now() - DURATIONS[period])
    table = seen.subquery()
    query = (
        select(
            table.c.technique_id,
            func.count().label("alerts"),
            func.max(table.c.last_seen).label("last_seen"),
            func.array_agg(func.distinct(table.c.rule_id)).label("rules"),
        )
        .group_by(table.c.technique_id)
        .order_by(func.count().desc(), table.c.technique_id)
    )
    async with engine.connect() as connection:
        rows = (await connection.execute(query)).mappings().all()
    catalogue: Catalogue = request.app.state.catalogue
    today: date = datetime.now(UTC).date()
    return {
        "techniques": [
            dict(row) | {"context": catalogue.describe(row["technique_id"], today)} for row in rows
        ],
        "catalogue": catalogue.edition(today),
    }
