"""Rapports : chiffres du SOC sur une période, et exports pour un tableur."""

import csv
import io
from collections.abc import Iterable, Sequence
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Response
from sqlalchemy import func, select

from backend.api.security import Engine, Viewer
from backend.database.models import Incident, SplunkAlert
from backend.services import statistics
from backend.services.activity import DURATIONS, Period
from backend.services.labels import SEVERITIES, STATUSES, VERDICTS

router = APIRouter(prefix="/api/reports", tags=["reports"])

# Un tableur prend pour une formule une cellule qui commence ainsi.
FORMULA = ("=", "+", "-", "@", "\t", "\r")


@router.get("")
async def soc(_: Viewer, engine: Engine, period: Period = "7d") -> dict[str, Any]:
    """Alertes par gravité et par règle, délais de traitement, verdicts et réponses."""
    async with engine.connect() as connection:
        return {
            "alerts": await statistics.alerts_by_severity(connection, period),
            "rules": [dict(row) for row in await statistics.alerts_by_rule(connection, period)],
            "handling": await statistics.handling(connection, period),
        }


def _cell(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, datetime):
        return value.isoformat(timespec="seconds")
    text = " ".join(str(item) for item in value) if isinstance(value, list) else str(value)
    return f"'{text}" if text.startswith(FORMULA) else text


def _spreadsheet(name: str, titles: Sequence[str], rows: Iterable[Sequence[object]]) -> Response:
    buffer = io.StringIO()
    writer = csv.writer(buffer, delimiter=";")
    writer.writerow(titles)
    writer.writerows([_cell(value) for value in row] for row in rows)
    # Le BOM fait lire les accents correctement par Excel.
    return Response(
        "\ufeff" + buffer.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="mcp-sentinel-{name}.csv"'},
    )


@router.get("/alerts.csv", response_class=Response)
async def alerts(_: Viewer, engine: Engine, period: Period = "7d") -> Response:
    """Alertes de la période."""
    query = (
        select(SplunkAlert)
        .where(SplunkAlert.last_seen > func.now() - DURATIONS[period])
        .order_by(SplunkAlert.last_seen.desc())
    )
    async with engine.connect() as connection:
        found = (await connection.execute(query)).mappings().all()
    return _spreadsheet(
        "alertes",
        (
            "Identifiant",
            "Vue la dernière fois",
            "Règle",
            "Nom",
            "Gravité",
            "Constat",
            "Agents",
            "Outils",
            "Ressources",
            "Techniques MITRE ATLAS",
            "Événements",
        ),
        (
            (
                row["alert_id"],
                row["last_seen"],
                row["rule_id"],
                row["rule_name"],
                SEVERITIES[row["severity"]],
                row["evidence"],
                row["agents"],
                row["tools"],
                row["resources"],
                row["atlas_techniques"],
                row["event_count"],
            )
            for row in found
        ),
    )


@router.get("/incidents.csv", response_class=Response)
async def incidents(_: Viewer, engine: Engine, period: Period = "7d") -> Response:
    """Incidents ouverts pendant la période."""
    query = (
        select(Incident)
        .where(Incident.opened_at > func.now() - DURATIONS[period])
        .order_by(Incident.number)
    )
    async with engine.connect() as connection:
        found = (await connection.execute(query)).mappings().all()
    return _spreadsheet(
        "incidents",
        (
            "Numéro",
            "Titre",
            "Gravité",
            "Statut",
            "Analyste",
            "Ouvert le",
            "Clos le",
            "Verdict",
            "Conclusion",
        ),
        (
            (
                row["number"],
                row["title"],
                SEVERITIES[row["severity"]],
                STATUSES[row["status"]],
                row["assignee"],
                row["opened_at"],
                row["closed_at"],
                VERDICTS[row["verdict"]] if row["verdict"] else None,
                row["summary"],
            )
            for row in found
        ),
    )
