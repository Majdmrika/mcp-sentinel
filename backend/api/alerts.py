"""Alertes levées par les règles de Splunk, telles que MCP Sentinel les a reçues."""

from collections.abc import Sequence
from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import ColumnElement, RowMapping, Select, case, func, select

from backend.api.security import Engine, Splunk, Viewer
from backend.database.models import Incident, IncidentAlert, SplunkAlert
from backend.services import activity, statistics
from backend.services.activity import DURATIONS, Period
from backend.services.incidents import RANK
from backend.services.paging import MAX_PAGES, PAGE_SIZE, Order, Word, ordered, read_page

router = APIRouter(prefix="/api/alerts", tags=["alerts"])


class AlertFilter(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    period: Literal["24h", "7d", "30d", "all"] = "7d"
    severity: Literal["critical", "high", "medium", "low"] | None = None
    rule: Annotated[str | None, Field(pattern=r"^MCP-\d{3}$")] = None
    agent: Word | None = None
    user: Word | None = None
    attack: Word | None = None
    # Dans le nom de la règle, l'explication, les personnes, les outils et les documents.
    text: Word | None = None
    # « none » : alerte qu'aucun incident ne suit.
    status: Literal["none", "new", "in_progress", "closed"] | None = None
    sort: Literal["last_seen", "first_seen", "severity", "rule", "event_count", "status"] = (
        "last_seen"
    )
    order: Order = "desc"
    page: int = Field(default=1, ge=1, le=MAX_PAGES)


def followed() -> Select[Any]:
    """Chaque alerte, avec le dernier incident qui la suit."""
    latest = (
        select(
            IncidentAlert.alert_id,
            Incident.number,
            Incident.status,
            Incident.verdict,
            func.row_number()
            .over(partition_by=IncidentAlert.alert_id, order_by=Incident.number.desc())
            .label("rank"),
        )
        .join(Incident, Incident.incident_id == IncidentAlert.incident_id)
        .subquery()
    )
    return select(
        SplunkAlert.__table__,
        latest.c.number.label("incident_number"),
        latest.c.status.label("incident_status"),
        latest.c.verdict.label("incident_verdict"),
    ).outerjoin(latest, (latest.c.alert_id == SplunkAlert.alert_id) & (latest.c.rank == 1))


def public(row: RowMapping) -> dict[str, Any]:
    # L'identifiant de recherche de Splunk ne sert qu'au récepteur.
    return {name: value for name, value in row.items() if name != "splunk_sid"}


def _containing(text: str) -> ColumnElement[bool]:
    alert = SplunkAlert
    names = (alert.agents, alert.users, alert.servers, alert.tools, alert.resources)
    written = [func.array_to_string(column, " ") for column in names]
    texts = func.concat_ws(" ", alert.rule_id, alert.rule_name, alert.evidence, *written)
    return texts.icontains(text, autoescape=True)


def _sorted(alert: Any, by: str) -> ColumnElement[Any]:
    if by == "severity":
        return case(RANK, value=alert.severity)
    if by == "status":
        # Une alerte que personne ne suit demande la première un regard.
        rank = case({"new": 2, "in_progress": 1, "closed": 0}, value=alert.incident_status)
        return func.coalesce(rank, 3)
    column: ColumnElement[Any] = alert.rule_id if by == "rule" else alert[by]
    return column


@router.get("")
async def listing(
    _: Viewer, engine: Engine, wanted: Annotated[AlertFilter, Query()]
) -> dict[str, Any]:
    """Alertes, de la plus récente à la plus ancienne."""
    found = followed()
    if wanted.period != "all":
        found = found.where(SplunkAlert.last_seen > func.now() - DURATIONS[wanted.period])
    if wanted.severity:
        found = found.where(SplunkAlert.severity == wanted.severity)
    if wanted.rule:
        found = found.where(SplunkAlert.rule_id == wanted.rule)
    if wanted.agent:
        found = found.where(SplunkAlert.agents.contains([wanted.agent]))
    if wanted.user:
        found = found.where(SplunkAlert.users.contains([wanted.user]))
    if wanted.attack:
        found = found.where(SplunkAlert.attack_types.contains([wanted.attack]))
    if wanted.text:
        found = found.where(_containing(wanted.text))
    matching = found.subquery()
    if wanted.status == "none":
        kept = select(matching).where(matching.c.incident_status.is_(None))
    elif wanted.status:
        kept = select(matching).where(matching.c.incident_status == wanted.status)
    else:
        kept = select(matching)
    async with engine.connect() as connection:
        first = ordered(_sorted(matching.c, wanted.sort), wanted.order)
        listed = kept.order_by(first, matching.c.last_seen.desc(), matching.c.alert_id)
        page = await read_page(connection, listed, wanted.page)
        rules = (
            await connection.execute(
                select(SplunkAlert.rule_id, func.max(SplunkAlert.rule_name).label("rule_name"))
                .group_by(SplunkAlert.rule_id)
                .order_by(SplunkAlert.rule_id)
            )
        ).mappings()
        attacks = await connection.scalars(
            select(func.unnest(SplunkAlert.attack_types).label("attack")).distinct()
        )
        return page.public("alerts") | {
            "alerts": [public(row) for row in page.rows],
            "rules": [dict(row) for row in rules],
            "attacks": sorted(attacks),
        }


async def _found(engine: Engine, alert_ids: Sequence[UUID]) -> Sequence[RowMapping]:
    async with engine.connect() as connection:
        query = followed().where(SplunkAlert.alert_id.in_(alert_ids))
        found: Sequence[RowMapping] = (await connection.execute(query)).mappings().all()
        return found


@router.get("/timeline")
async def timeline(_: Viewer, engine: Engine, period: Period = "24h") -> list[dict[str, Any]]:
    """Alertes de chaque gravité au fil du temps. Une barre vide vaut zéro."""
    async with engine.connect() as connection:
        return await statistics.alerts_over_time(connection, period)


@router.get("/attacks")
async def attacks(_: Viewer, engine: Engine, period: Period = "24h") -> dict[str, Any]:
    """Types d'attaque au fil du temps, avec les mêmes barres que ``/timeline``."""
    async with engine.connect() as connection:
        return await statistics.attacks_over_time(connection, period)


@router.get("/decisions")
async def decisions(
    _: Viewer,
    engine: Engine,
    splunk: Splunk,
    alert: Annotated[list[UUID], Query(max_length=PAGE_SIZE)],
) -> dict[UUID, dict[str, int]]:
    """Ce que la passerelle a décidé pour les appels à l'origine de ces alertes, lu dans Splunk."""
    return await activity.decisions_of(splunk, await _found(engine, alert))


@router.get("/{alert_id}")
async def detail(_: Viewer, engine: Engine, alert_id: UUID) -> dict[str, Any]:
    """Une alerte."""
    found = await _found(engine, [alert_id])
    if not found:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "alerte inconnue")
    return public(found[0])
