"""Intégration Splunk : liaison, HEC, index, ingestion et règles de détection."""

import asyncio
from typing import Any

from fastapi import APIRouter
from sqlalchemy import and_, func, select

from backend.api.security import Engine, Splunk, Viewer
from backend.database.models import DeliveryStatus, OutboxEvent, SplunkAlert
from backend.integrations.splunk.reader import SplunkUnavailableError
from backend.services import activity

router = APIRouter(prefix="/api/splunk", tags=["splunk"])

SHOWN_REJECTIONS = 20


@router.get("")
async def state(_: Viewer, engine: Engine, splunk: Splunk) -> dict[str, Any]:
    """État des deux liaisons. Répond aussi quand Splunk est éteint, et le dit."""
    pending = and_(OutboxEvent.delivered_at.is_(None), OutboxEvent.rejected_at.is_(None))
    async with engine.connect() as connection:
        delivery = (await connection.execute(select(DeliveryStatus))).mappings().one()
        journal = (
            (
                await connection.execute(
                    select(
                        func.count(OutboxEvent.delivered_at).label("delivered"),
                        func.count().filter(pending).label("pending"),
                        func.count(OutboxEvent.rejected_at).label("rejected"),
                        func.min(OutboxEvent.recorded_at).filter(pending).label("oldest_pending"),
                    )
                )
            )
            .mappings()
            .one()
        )
    try:
        version, problem = await splunk.version(), None
    except SplunkUnavailableError as error:
        version, problem = None, str(error)
    return {
        "search": {"available": version is not None, "version": version, "problem": problem},
        "hec": {"healthy": await splunk.hec_healthy()},
        "delivery": {name: value for name, value in delivery.items() if name != "id"},
        "journal": dict(journal),
    }


@router.get("/runs")
async def runs(_: Viewer, splunk: Splunk) -> dict[str, Any]:
    """Dernière exécution de chaque règle : une alerte n'est jamais plus récente que cela."""
    found = await splunk.runs()
    last = max((run["ran_at"] for run in found.values()), default=None)
    return {"last_run": last, "rules": found}


@router.get("/rejections")
async def rejections(_: Viewer, engine: Engine) -> dict[str, Any]:
    """Derniers événements que Splunk a définitivement refusés, sans leur contenu."""
    rejected = OutboxEvent.rejected_at.is_not(None)
    query = (
        select(
            OutboxEvent.event_id,
            OutboxEvent.payload["event_type"].astext.label("event_type"),
            OutboxEvent.recorded_at,
            OutboxEvent.rejected_at,
            OutboxEvent.rejection,
        )
        .where(rejected)
        .order_by(OutboxEvent.rejected_at.desc())
        .limit(SHOWN_REJECTIONS)
    )
    async with engine.connect() as connection:
        rows = (await connection.execute(query)).mappings().all()
        total = await connection.scalar(select(func.count()).where(rejected))
    return {"rejections": [dict(row) for row in rows], "total": total}


@router.get("/statistics")
async def statistics(_: Viewer, engine: Engine, splunk: Splunk) -> dict[str, Any]:
    """Contenu des index, événements par jour, délai d'indexation et règles chargées."""
    indexes, per_day, delay, rules = await asyncio.gather(
        activity.indexes(splunk),
        activity.ingestion(splunk),
        activity.delay(splunk),
        splunk.rules(),
    )
    async with engine.connect() as connection:
        raised = {
            rule: {"alerts": count, "last_alert": last}
            for rule, count, last in await connection.execute(
                select(SplunkAlert.rule_id, func.count(), func.max(SplunkAlert.last_seen)).group_by(
                    SplunkAlert.rule_id
                )
            )
        }
    return {
        "indexes": indexes,
        "per_day": per_day,
        "delay": delay,
        "rules": [
            rule | raised.get(rule["rule_id"], {"alerts": 0, "last_alert": None}) for rule in rules
        ],
    }
