"""Ce que Splunk sait de l'activité des agents : recherches SPL de la console et leurs résultats.

Les recherches s'appuient sur les macros de l'application Splunk, comme les règles et les tableaux
de bord : une même question a donc la même réponse partout. Un filtre n'est jamais recopié sans
contrôle : sa forme est vérifiée, et aucun caractère qui a un sens en SPL n'est accepté.
"""

import asyncio
import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import RowMapping

from backend.core.verdicts import Decision
from backend.gateway.events import EventType, Severity
from backend.integrations.splunk.events import INDEXES
from backend.integrations.splunk.search import SplunkSearch
from backend.services.paging import Word

PAGE_SIZE = 50
MAX_PAGES = 200
# Appels montrés dans une enquête. Au-delà, l'explorateur d'événements prend le relais.
MAX_CALLS = 500
# Liens entre un agent, un outil et une ressource : un graphe plus chargé ne se lit plus.
MAX_LINKS = 200

Period = Literal["24h", "7d", "30d"]
DURATIONS: dict[str, timedelta] = {
    "24h": timedelta(hours=24),
    "7d": timedelta(days=7),
    "30d": timedelta(days=30),
}
DECISIONS = "(index=mcp_gateway OR index=mcp_security) event_type=mcp_tool_decision"
# Largeur d'une barre du graphique, pour en avoir une trentaine au plus.
SPANS: dict[str, str] = {"24h": "1h", "7d": "6h", "30d": "1d"}


class EventFilter(BaseModel):
    """Filtres de l'explorateur d'événements."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    period: Period = "24h"
    # « mcp_detection » : signal du moteur de sécurité, que l'envoi vers Splunk détache de l'appel.
    event_type: EventType | Literal["mcp_detection"] | None = None
    decision: Decision | None = None
    severity: Severity | None = None
    agent: Word | None = None
    tool: Word | None = None
    session: UUID | None = None
    correlation: UUID | None = None
    text: Word | None = None
    page: int = Field(default=1, ge=1, le=MAX_PAGES)

    def spl(self) -> str:
        """Recherche lisible, à relancer telle quelle dans Splunk."""
        fields = {
            "event_type": self.event_type,
            "decision": self.decision,
            "severity": self.severity,
            "agent_id": self.agent,
            "tool_name": self.tool,
            "session_id": self.session,
            "correlation_id": self.correlation,
        }
        terms = [f'{name}="{value}"' for name, value in fields.items() if value is not None]
        if self.text is not None:
            terms.append(f'"*{self.text}*"')
        if self.event_type is None:
            # Un battement par service toutes les cinq minutes masquerait le reste.
            terms.append(f'NOT event_type="{EventType.HEARTBEAT}"')
        return " ".join(["index=mcp_*", *terms, "`mcp_scope`", "| dedup event_id"])


@dataclass(frozen=True, slots=True)
class EventPage:
    events: list[dict[str, Any]]
    total: int
    spl: str


async def events(splunk: SplunkSearch, wanted: EventFilter) -> EventPage:
    """Une page d'événements complets, du plus récent au plus ancien."""
    spl = wanted.spl()
    first = (wanted.page - 1) * PAGE_SIZE
    rows = await splunk.rows(
        f"{spl} | eventstats count as total | sort 0 - _time | streamstats count as rank"
        f" | where rank>{first} AND rank<={first + PAGE_SIZE}"
        " | eval brut=_raw, dans=index | table total dans brut",
        f"-{wanted.period}",
    )
    found = [{"index": row["dans"], **json.loads(row["brut"])} for row in rows]
    return EventPage(found, int(rows[0]["total"]) if rows else 0, spl)


async def timeline(splunk: SplunkSearch, period: Period) -> list[dict[str, Any]]:
    """Décisions de la passerelle, barre par barre. Une barre vide vaut zéro."""
    rows = await splunk.rows(
        f"`mcp_calls` | timechart span={SPANS[period]} limit=0"
        ' count(eval(decision="allow")) as allow'
        ' count(eval(decision="require_approval")) as require_approval'
        ' count(eval(decision="deny")) as deny',
        f"-{period}",
    )
    decisions = [str(item) for item in Decision]
    return [
        {"time": row["_time"], **{name: int(row.get(name) or 0) for name in decisions}}
        for row in rows
    ]


async def refusals(splunk: SplunkSearch, period: Period) -> list[dict[str, Any]]:
    """Pourquoi la passerelle a refusé, du motif le plus fréquent au plus rare."""
    rows = await splunk.rows(
        "`mcp_calls` | where refused=1 | stats count by reason | sort - count", f"-{period}"
    )
    return [{"reason": row["reason"], "count": int(row["count"])} for row in rows]


async def agents(splunk: SplunkSearch, period: Period) -> dict[str, dict[str, Any]]:
    """Activité de chaque agent."""
    rows = await splunk.rows(
        "`mcp_calls` | stats count as calls sum(refused) as refused dc(session_id) as sessions"
        " max(risk_score) as peak_risk max(_time) as last_seen by agent_id",
        f"-{period}",
    )
    return {
        row["agent_id"]: _numbers(row, "calls", "refused", "sessions", "peak_risk")
        | {"last_seen": _moment(row["last_seen"])}
        for row in rows
    }


async def tools(splunk: SplunkSearch, period: Period) -> dict[str, dict[str, Any]]:
    """Utilisation de chaque outil. Le délai est celui des appels qui ont abouti au serveur."""
    rows = await splunk.rows(
        '`mcp_activity` | eval demande=if(event_type="mcp_tool_decision",1,0),'
        ' echec=if(event_type="mcp_tool_execution" AND outcome!="success",1,0),'
        ' delai=if(event_type="mcp_tool_execution",latency_ms,null())'
        " | stats sum(demande) as calls sum(refused) as refused sum(echec) as failed"
        " perc95(delai) as latency max(_time) as last_seen by tool_name",
        f"-{period}",
    )
    return {
        row["tool_name"]: _numbers(row, "calls", "refused", "failed")
        | {
            "latency_ms": round(float(row["latency"]), 1) if row.get("latency") else None,
            "last_seen": _moment(row["last_seen"]),
        }
        for row in rows
    }


async def behaviour(
    splunk: SplunkSearch, period: Period, agent: str | None = None, tool: str | None = None
) -> list[dict[str, Any]]:
    """Décisions, score le plus haut et délai du serveur au fil du temps, barre par barre."""
    who = "".join(
        f' {field}="{value}"'
        for field, value in (("agent_id", agent), ("tool_name", tool))
        if value
    )
    decided = 'event_type="mcp_tool_decision" AND decision='
    counts = " ".join(f'count(eval({decided}"{item}")) as {item}' for item in Decision)
    rows = await splunk.rows(
        f"`mcp_activity`{' | search' + who if who else ''}"
        ' | eval delai=if(event_type="mcp_tool_execution",latency_ms,null())'
        f" | timechart span={SPANS[period]} limit=0 {counts}"
        " max(risk_score) as risk perc95(delai) as latency",
        f"-{period}",
    )
    return [
        {"time": row["_time"], **_numbers(row, *Decision)}
        | {
            name: round(float(row[name]), 1) if row.get(name) else None
            for name in ("risk", "latency")
        }
        for row in rows
    ]


async def decisions_of(
    splunk: SplunkSearch, alerts: Iterable[RowMapping | Mapping[str, Any]]
) -> dict[UUID, dict[str, int]]:
    """Ce que la passerelle a décidé pour les appels à l'origine de chaque alerte."""
    alerts = [alert for alert in alerts if alert["event_ids"]]
    if not alerts:
        return {}
    wanted = sorted({str(event) for alert in alerts for event in alert["event_ids"]})
    margin = timedelta(hours=1)
    names = ",".join(f'"{event}"' for event in wanted)
    rows = await splunk.rows(
        f"{DECISIONS} event_id IN ({names}) | dedup event_id | table event_id decision",
        _epoch(min(alert["first_seen"] for alert in alerts) - margin),
        _epoch(max(alert["last_seen"] for alert in alerts) + margin),
        limit=len(wanted),
    )
    decided = {row["event_id"]: row["decision"] for row in rows}
    counted: dict[UUID, dict[str, int]] = {}
    for alert in alerts:
        counts: dict[str, int] = {}
        for event in alert["event_ids"]:
            if decision := decided.get(str(event)):
                counts[decision] = counts.get(decision, 0) + 1
        counted[alert["alert_id"]] = counts
    return counted


class CallFilter(BaseModel):
    """Appels sur lesquels porte une enquête libre. Sans filtre : toute la passerelle."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    period: Period = "24h"
    agent: Word | None = None
    user: Word | None = None
    tool: Word | None = None
    session: UUID | None = None

    def scope(self) -> "Scope":
        fields = {
            "agent_id": self.agent,
            "user_id": self.user,
            "tool_name": self.tool,
            "session_id": self.session,
        }
        terms = [f'{name}="{value}"' for name, value in fields.items() if value is not None]
        # Un filtre peut ne rien désigner : c'est alors une liste vide, pas une erreur.
        return Scope(" ".join([f"{DECISIONS} `mcp_scope`", *terms]), f"-{self.period}", "now")


@dataclass(frozen=True, slots=True)
class Scope:
    """Des appels d'outils à relire : recherche et bornes de temps."""

    spl: str
    earliest: str
    latest: str


def behind(alerts: Iterable[RowMapping | Mapping[str, Any]]) -> Scope | None:
    """Appels des sessions que ces alertes désignent, une heure de part et d'autre."""
    alerts = [alert for alert in alerts if alert["sessions"] or alert["event_ids"]]
    if not alerts:
        return None
    named = {
        "session_id": {str(session) for alert in alerts for session in alert["sessions"]},
        "event_id": {str(event) for alert in alerts for event in alert["event_ids"]},
    }
    wanted = " OR ".join(
        f"{field} IN ({','.join(f'"{name}"' for name in sorted(names))})"
        for field, names in named.items()
        if names
    )
    margin = timedelta(hours=1)
    return Scope(
        f"{DECISIONS} ({wanted})",
        _epoch(min(alert["first_seen"] for alert in alerts) - margin),
        _epoch(max(alert["last_seen"] for alert in alerts) + margin),
    )


async def trace(splunk: SplunkSearch, scope: Scope | None) -> dict[str, Any]:
    """Derniers appels, dans l'ordre, avec leur vrai total, et tous les liens entre eux."""
    if scope is None:
        return {"calls": [], "total": 0, "limit": MAX_CALLS, "links": [], "links_total": 0}
    (calls, total), (links, links_total) = await asyncio.gather(
        _calls(splunk, scope), _links(splunk, scope)
    )
    return {
        "calls": calls,
        "total": total,
        "limit": MAX_CALLS,
        "links": links,
        "links_total": links_total,
    }


async def _links(splunk: SplunkSearch, scope: Scope) -> tuple[list[dict[str, Any]], int]:
    """Quel agent a demandé quoi, avec quel outil, et ce que la passerelle a décidé."""
    names = ("agent_id", "tool_name", "resource", "decision")
    # Sans valeur, « stats by » écarterait l'appel : un tiret le garde dans le compte.
    rows = await splunk.rows(
        f'{scope.spl} | dedup event_id | fillnull value="-" {" ".join(names)}'
        " | stats count as calls dc(session_id) as sessions max(risk_score) as risk"
        f" by {' '.join(names)} | eventstats count as total | sort {MAX_LINKS} - calls",
        scope.earliest,
        scope.latest,
    )
    links = [
        {name: None if row[name] == "-" else row[name] for name in names}
        | _numbers(row, "calls", "sessions", "risk")
        for row in rows
    ]
    return links, int(rows[0]["total"]) if rows else 0


async def _calls(splunk: SplunkSearch, scope: Scope) -> tuple[list[dict[str, Any]], int]:
    fields = (
        "event_id",
        "timestamp",
        "agent_id",
        "user_id",
        "session_id",
        "tool_name",
        "resource",
        "decision",
        "reason",
        "risk_score",
    )
    rows = await splunk.rows(
        f"{scope.spl} | dedup event_id | eventstats count as total | sort 0 - _time"
        f" | head {MAX_CALLS} | reverse | table total {' '.join(fields)}",
        scope.earliest,
        scope.latest,
    )
    calls = [{name: row.get(name) for name in fields} for row in rows]
    for call in calls:
        call["risk_score"] = int(call["risk_score"]) if call["risk_score"] else None
    return calls, int(rows[0]["total"]) if rows else 0


async def indexes(splunk: SplunkSearch) -> list[dict[str, Any]]:
    """Contenu des six index du projet, essais compris : c'est bien ce que Splunk a reçu."""
    rows = await splunk.rows(
        "| tstats count min(_time) as first max(_time) as last where index=mcp_* by index", "0"
    )
    known = {row["index"]: row for row in rows}
    return [
        {
            "index": name,
            "events": int(known[name]["count"]) if name in known else 0,
            "first": _moment(known[name]["first"]) if name in known else None,
            "last": _moment(known[name]["last"]) if name in known else None,
        }
        for name in INDEXES
    ]


async def ingestion(splunk: SplunkSearch) -> list[dict[str, Any]]:
    """Événements reçus chaque jour depuis deux semaines."""
    rows = await splunk.rows(
        "| tstats count where index=mcp_* by _time span=1d"
        " | timechart span=1d sum(count) as events | fillnull value=0 events",
        "-14d@d",
    )
    return [{"time": row["_time"], "events": int(float(row["events"]))} for row in rows]


async def delay(splunk: SplunkSearch) -> dict[str, float | None]:
    """Secondes entre un événement et son arrivée dans l'index, sur les sept derniers jours."""
    rows = await splunk.rows(
        "index=mcp_* `mcp_scope` | eval delai=_indextime-_time"
        " | stats median(delai) as median perc95(delai) as p95",
        "-7d",
    )
    (row,) = rows or [{}]
    return {
        name: round(float(row[name]), 1) if row.get(name) else None for name in ("median", "p95")
    }


def _numbers(row: Mapping[str, Any], *names: str) -> dict[str, Any]:
    return {name: int(float(row.get(name) or 0)) for name in names}


def _moment(value: str) -> datetime:
    return datetime.fromtimestamp(float(value), UTC)


def _epoch(value: datetime) -> str:
    return f"{value.timestamp():.0f}"
