"""Chiffres du SOC, calculés sur les alertes et les incidents de PostgreSQL."""

from collections.abc import Iterable, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import RowMapping, Select, and_, func, select, true
from sqlalchemy.ext.asyncio import AsyncConnection

from backend.database.models import (
    Approval,
    Incident,
    IncidentAlert,
    IncidentEntry,
    Notification,
    ResponseAction,
    SplunkAlert,
    ToolQuarantine,
)
from backend.services.activity import DURATIONS, Period
from backend.services.incidents import Action, Status

# Mêmes largeurs que les graphiques tirés de Splunk (activity.SPANS).
WIDTHS: dict[Period, timedelta] = {
    "24h": timedelta(hours=1),
    "7d": timedelta(hours=6),
    "30d": timedelta(days=1),
}
SEVERITIES = ("critical", "high", "medium", "low")
# Début commun des barres : deux lectures de la même période ont les mêmes.
ORIGIN = datetime(2026, 1, 1, tzinfo=UTC)


def _since(period: Period) -> Any:
    return func.now() - DURATIONS[period]


async def _counts(connection: AsyncConnection, query: Select[Any, int]) -> dict[str, int]:
    return {str(name): count for name, count in await connection.execute(query)}


async def alerts_by_severity(connection: AsyncConnection, period: Period) -> dict[str, int]:
    return await _counts(
        connection,
        select(SplunkAlert.severity, func.count())
        .where(SplunkAlert.last_seen > _since(period))
        .group_by(SplunkAlert.severity),
    )


async def alerts_over_time(connection: AsyncConnection, period: Period) -> list[dict[str, Any]]:
    """Alertes de chaque gravité, barre par barre. Leur somme est celle d'``alerts_by_severity``."""
    bar = _bar(period)
    counted = {
        (at, severity): count
        for at, severity, count in await connection.execute(
            select(bar, SplunkAlert.severity, func.count())
            .where(SplunkAlert.last_seen > _since(period))
            .group_by(bar, SplunkAlert.severity)
        )
    }
    bars = await _bars(connection, period, {at for at, _ in counted})
    return [{"time": at} | {name: counted.get((at, name), 0) for name in SEVERITIES} for at in bars]


async def attacks_over_time(connection: AsyncConnection, period: Period) -> dict[str, Any]:
    """Alertes de chaque type d'attaque, barre par barre, du plus fréquent au plus rare.

    Une alerte qui porte deux types compte dans les deux lignes. ``None`` : aucun type indiqué.
    """
    kinds = func.unnest(SplunkAlert.attack_types).table_valued("kind").render_derived().lateral()
    bar = _bar(period)
    counted: dict[str | None, dict[datetime, int]] = {}
    for at, kind, count in await connection.execute(
        select(bar, kinds.c.kind, func.count())
        .select_from(SplunkAlert)
        # Jointure externe : une alerte sans type reste comptée.
        .outerjoin(kinds, true())
        .where(SplunkAlert.last_seen > _since(period))
        .group_by(bar, kinds.c.kind)
    ):
        counted.setdefault(kind, {})[at] = count
    bars = await _bars(connection, period, {at for counts in counted.values() for at in counts})
    rows = sorted(counted.items(), key=lambda row: (-sum(row[1].values()), row[0] or ""))
    return {
        "times": bars,
        "attacks": [
            {"attack": kind, "counts": [counts.get(at, 0) for at in bars]} for kind, counts in rows
        ],
    }


def _bar(period: Period) -> Any:
    return func.date_bin(WIDTHS[period], SplunkAlert.last_seen, ORIGIN)


async def _bars(
    connection: AsyncConnection, period: Period, seen: Iterable[datetime]
) -> list[datetime]:
    """Début de chaque barre de la période. Une barre vide compte aussi."""
    width = WIDTHS[period]
    start = func.date_bin(width, _since(period), ORIGIN)
    first, last = (await connection.execute(select(start, func.now()))).one()
    # Une horloge en avance peut dater une alerte d'un peu plus tard que maintenant.
    last = max([last, *seen])
    return [first + width * step for step in range((last - first) // width + 1)]


async def waiting(connection: AsyncConnection) -> dict[str, int]:
    """Ce qui attend un humain en ce moment."""
    open_responses = (
        select(func.count())
        .select_from(ResponseAction)
        .join(Incident, Incident.incident_id == ResponseAction.incident_id)
        .where(ResponseAction.decision.is_(None), Incident.status != Status.CLOSED)
    )
    questions = {
        "responses": open_responses,
        "approvals": select(func.count())
        .select_from(Approval)
        .where(Approval.decision.is_(None), Approval.expires_at > func.now()),
        "quarantines": select(func.count())
        .select_from(ToolQuarantine)
        .where(ToolQuarantine.released_at.is_(None)),
        "notifications": select(func.count())
        .select_from(Notification)
        .where(Notification.read_at.is_(None)),
        "incidents": select(func.count())
        .select_from(Incident)
        .where(Incident.status == Status.NEW),
    }
    return {name: await connection.scalar(query) or 0 for name, query in questions.items()}


async def open_incidents(connection: AsyncConnection) -> dict[str, int]:
    return await _counts(
        connection,
        select(Incident.severity, func.count())
        .where(Incident.status != Status.CLOSED)
        .group_by(Incident.severity),
    )


async def alerts_by_rule(connection: AsyncConnection, period: Period) -> Sequence[RowMapping]:
    """Alertes de chaque règle, et combien d'entre elles ont été jugées fausses."""
    false_alarm = (
        select(IncidentAlert.alert_id)
        .join(Incident, Incident.incident_id == IncidentAlert.incident_id)
        .where(Incident.verdict == "false_positive")
    )
    query = (
        select(
            SplunkAlert.rule_id,
            SplunkAlert.rule_name,
            SplunkAlert.severity,
            func.count().label("alerts"),
            func.count().filter(SplunkAlert.alert_id.in_(false_alarm)).label("false_positives"),
        )
        .where(SplunkAlert.last_seen > _since(period))
        .group_by(SplunkAlert.rule_id, SplunkAlert.rule_name, SplunkAlert.severity)
        .order_by(func.count().desc(), SplunkAlert.rule_id)
    )
    return (await connection.execute(query)).mappings().all()


async def handling(connection: AsyncConnection, period: Period) -> dict[str, Any]:
    """Traitement des incidents ouverts pendant la période. Délais médians, en secondes."""
    taken = (
        select(
            IncidentEntry.incident_id,
            func.min(IncidentEntry.recorded_at).label("at"),
        )
        .where(IncidentEntry.action.in_((Action.TAKEN, Action.CLOSED)))
        .group_by(IncidentEntry.incident_id)
        .subquery()
    )

    def median(end: Any) -> Any:
        seconds = func.extract("epoch", end - Incident.opened_at)
        return func.percentile_cont(0.5).within_group(seconds)

    row = (
        (
            await connection.execute(
                select(
                    func.count().label("opened"),
                    func.count(Incident.closed_at).label("closed"),
                    median(taken.c.at).label("seconds_to_take"),
                    median(Incident.closed_at).label("seconds_to_close"),
                )
                .select_from(Incident)
                .outerjoin(taken, taken.c.incident_id == Incident.incident_id)
                .where(Incident.opened_at > _since(period))
            )
        )
        .mappings()
        .one()
    )
    verdicts = await _counts(
        connection,
        select(Incident.verdict, func.count())
        .where(and_(Incident.verdict.is_not(None), Incident.opened_at > _since(period)))
        .group_by(Incident.verdict),
    )
    first_alert = await connection.scalar(
        select(
            func.percentile_cont(0.5).within_group(
                func.extract("epoch", SplunkAlert.received_at - SplunkAlert.first_seen)
            )
        ).where(SplunkAlert.received_at > _since(period))
    )
    responses = await _counts(
        connection,
        select(func.coalesce(ResponseAction.decision, "waiting"), func.count())
        .where(ResponseAction.proposed_at > _since(period))
        .group_by(ResponseAction.decision),
    )
    numbers = {
        name: float(value) if name.startswith("seconds") and value is not None else value
        for name, value in row.items()
    }
    return numbers | {
        "verdicts": verdicts,
        "seconds_to_alert": float(first_alert) if first_alert is not None else None,
        "responses": responses,
    }
