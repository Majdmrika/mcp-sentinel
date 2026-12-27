"""Incidents : ouverts par une alerte assez grave, traités puis clos par un humain.

Le récepteur d'alertes ouvre un incident ou complète celui qui existe. Il ne peut ni le clore, ni
changer son statut : ses droits en base ne le permettent pas (migration 0008). Chaque geste laisse
une ligne dans l'historique et un événement pour Splunk, écrits dans la même transaction.
"""

import logging
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import timedelta
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Any, Literal, Self
from uuid import UUID, uuid4

import yaml
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator
from sqlalchemy import (
    ColumnElement,
    RowMapping,
    String,
    case,
    cast,
    func,
    insert,
    or_,
    select,
    update,
)
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.ext.asyncio import AsyncConnection

from backend.database.models import (
    ConsoleUser,
    Incident,
    IncidentAlert,
    IncidentEntry,
    ResponseAction,
    SplunkAlert,
)
from backend.gateway.events import EventType, SecurityEvent
from backend.gateway.journal import append
from backend.services.paging import MAX_PAGES, PAGE_SIZE, Order, Page, Word, ordered, read_page

logger = logging.getLogger("backend.services.incidents")

CRITERIA_FILE = Path(__file__).parents[2] / "incident_response" / "criteria.yaml"
MAX_RELATED = 10
RANK: dict[str, int] = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

State = Literal["open", "closed", "all"]
Priority = Literal["P1", "P2", "P3", "P4"]
# Tant que personne n'a choisi, la priorité suit la gravité, même si celle-ci monte.
USUAL_PRIORITY: dict[str, Priority] = {"critical": "P1", "high": "P2", "medium": "P3", "low": "P4"}
NOBODY = "-"
RuleId = Annotated[str, StringConstraints(pattern=r"^MCP-\d{3}$")]
PlaybookName = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z-]{0,59}$")]


class Status(StrEnum):
    NEW = "new"
    IN_PROGRESS = "in_progress"
    CLOSED = "closed"


class Verdict(StrEnum):
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    EXERCISE = "exercise"
    INCONCLUSIVE = "inconclusive"


class Action(StrEnum):
    OPENED = "opened"
    ALERT_ADDED = "alert_added"
    TAKEN = "taken"
    NOTED = "noted"
    CLOSED = "closed"
    REOPENED = "reopened"
    ASSIGNED = "assigned"
    PRIORITIZED = "prioritized"
    # Gestes de l'automatisation, et réponse d'un humain à ce qu'elle propose.
    ENRICHED = "enriched"
    NOTIFIED = "notified"
    PROPOSED = "proposed"
    EXECUTED = "executed"
    DECLINED = "declined"


class IncidentError(Exception):
    """Geste impossible ; le message est destiné à l'analyste."""


class Criteria(BaseModel):
    """Contenu de ``incident_response/criteria.yaml``."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    version: Literal[1] = 1
    minimum_severity: Literal["low", "medium", "high", "critical"] = "high"
    always: frozenset[RuleId] = frozenset()
    never: frozenset[RuleId] = frozenset()
    group_hours: int = Field(default=24, ge=1, le=24 * 7)
    playbooks: dict[RuleId, PlaybookName] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _no_contradiction(self) -> Self:
        if self.always & self.never:
            raise ValueError("une même règle est dans « always » et dans « never »")
        return self

    @classmethod
    def load(cls, path: Path = CRITERIA_FILE) -> Self:
        """Lève ``OSError``, ``yaml.YAMLError`` ou ``ValueError`` si le fichier ne convient pas."""
        return cls.model_validate(yaml.safe_load(path.read_bytes()))

    def opens(self, rule_id: str, severity: str) -> bool:
        if rule_id in self.never:
            return False
        return rule_id in self.always or RANK[severity] >= RANK[self.minimum_severity]


def load_criteria(path: Path = CRITERIA_FILE) -> Criteria:
    try:
        return Criteria.load(path)
    except (OSError, ValueError, yaml.YAMLError) as error:
        # Mieux vaut un incident selon les critères habituels qu'une attaque sans suite.
        logger.error(
            "Critères d'incident illisibles, valeurs par défaut : %s", type(error).__name__
        )
        return Criteria()


@dataclass(frozen=True, slots=True)
class Author:
    """Qui agit, et depuis quel composant."""

    name: str
    component: str
    environment: str


def subject_of(alert: Mapping[str, Any] | RowMapping) -> str:
    """Ce que l'incident désigne. Deux alertes qui désignent la même chose vont ensemble."""
    agents, users, servers = alert["agents"], alert["users"], alert["servers"]
    if len(agents) == 1:
        return f"agent:{agents[0]}"
    if len(servers) == 1:
        return f"server:{servers[0]}"
    # Sans agent ni serveur, l'alerte porte sur un compte de la console.
    if len(users) == 1 and not agents and not servers:
        return f"account:{users[0]}"
    return f"rule:{alert['rule_id']}"


async def _record(
    connection: AsyncConnection,
    incident: RowMapping,
    action: Action,
    author: Author,
    text: str,
    alert: RowMapping | None = None,
    **details: Any,
) -> None:
    """Une ligne d'historique, et le même geste envoyé à Splunk avec l'état qui en résulte."""
    await connection.execute(
        insert(IncidentEntry)
        .values(
            incident_id=incident["incident_id"],
            revision=incident["revision"],
            action=action,
            author=author.name,
            text=text,
            alert_id=alert["alert_id"] if alert else None,
        )
        .inline()
    )
    event_type = {
        Action.OPENED: EventType.INCIDENT_OPENED,
        Action.CLOSED: EventType.INCIDENT_CLOSED,
    }.get(action, EventType.INCIDENT_UPDATED)
    state = {
        "id": str(incident["incident_id"]),
        "number": incident["number"],
        "revision": incident["revision"],
        "action": action,
        "author": author.name,
        "title": incident["title"],
        "subject": incident["subject"],
        "status": incident["status"],
        "severity": incident["severity"],
        "priority": incident["priority"] or USUAL_PRIORITY[incident["severity"]],
        "assignee": incident["assignee"],
        "verdict": incident["verdict"],
        "playbook": incident["playbook"],
        "opened_at": incident["opened_at"].isoformat(),
        "closed_at": incident["closed_at"].isoformat() if incident["closed_at"] else None,
        **details,
    }
    of_alert: dict[str, Any] = {}
    if alert:
        of_alert = {
            "alert_id": alert["alert_id"],
            "alert_key": alert["alert_key"],
            "rule_id": alert["rule_id"],
            "agent_id": _only(alert["agents"]),
            "user_id": _only(alert["users"]),
            "mcp_server": _only(alert["servers"]),
            "session_id": _only(alert["sessions"]),
            "related_events": alert["event_ids"] or None,
            "atlas_techniques": alert["atlas_techniques"] or None,
        }
        state |= {
            "attack_types": alert["attack_types"] or None,
            "tools": alert["tools"] or None,
            "resources": alert["resources"] or None,
        }
    await append(
        connection,
        SecurityEvent(
            event_type=event_type,
            source_component=author.component,
            environment=author.environment,
            correlation_id=incident["incident_id"],
            severity=incident["severity"],
            reason=text,
            incident={name: value for name, value in state.items() if value is not None},
            **of_alert,
        ),
    )


def _only(values: Sequence[Any]) -> Any | None:
    return values[0] if len(values) == 1 else None


async def _link(connection: AsyncConnection, incident_id: UUID, alert_id: UUID) -> None:
    await connection.execute(
        insert(IncidentAlert).values(incident_id=incident_id, alert_id=alert_id).inline()
    )


async def _open(
    connection: AsyncConnection,
    alert: RowMapping,
    criteria: Criteria,
    author: Author,
    text: str,
) -> RowMapping:
    subject = subject_of(alert)
    incident = (
        (
            await connection.execute(
                insert(Incident)
                .values(
                    incident_id=uuid4(),
                    title=f"{alert['rule_name']} : {subject.partition(':')[2]}",
                    subject=subject,
                    severity=alert["severity"],
                    playbook=criteria.playbooks.get(alert["rule_id"]),
                    opened_by=author.name,
                    last_alert_at=alert["last_seen"],
                )
                .returning(*Incident.__table__.columns)
            )
        )
        .mappings()
        .one()
    )
    await _link(connection, incident["incident_id"], alert["alert_id"])
    await _record(connection, incident, Action.OPENED, author, text, alert)
    return incident


async def follow(
    connection: AsyncConnection, alert_id: UUID, criteria: Criteria, author: Author
) -> UUID | None:
    """Rattache une alerte nouvelle, ou qui continue, à un incident. L'ouvre s'il le faut.

    Rend l'incident ouvert par cet appel, sinon rien.
    """
    alert = await _alert(connection, SplunkAlert.alert_id == alert_id)
    subject = subject_of(alert)
    # Un geste à la fois par sujet : deux alertes simultanées n'ouvrent pas deux incidents.
    await connection.execute(select(func.pg_advisory_xact_lock(func.hashtextextended(subject, 2))))
    linked = (
        await connection.execute(
            select(Incident.incident_id, Incident.number, Incident.status, Incident.closed_at)
            .join(IncidentAlert, IncidentAlert.incident_id == Incident.incident_id)
            .where(IncidentAlert.alert_id == alert_id)
            .order_by(Incident.number.desc())
            .limit(1)
            .with_for_update(of=Incident)
        )
    ).one_or_none()
    if linked is not None:
        if linked.status != Status.CLOSED:
            await connection.execute(
                update(Incident)
                .where(Incident.incident_id == linked.incident_id)
                .values(
                    last_alert_at=func.greatest(Incident.last_alert_at, alert["last_seen"]),
                    updated_at=func.now(),
                )
            )
            return None
        if alert["last_seen"] <= linked.closed_at:
            return None
    window = timedelta(hours=criteria.group_hours)
    current = (
        (
            await connection.execute(
                select(Incident)
                .where(
                    Incident.subject == subject,
                    Incident.status != Status.CLOSED,
                    Incident.last_alert_at >= alert["first_seen"] - window,
                    Incident.last_alert_at <= alert["last_seen"] + window,
                )
                .order_by(Incident.number.desc())
                .limit(1)
                .with_for_update()
            )
        )
        .mappings()
        .one_or_none()
    )
    if current is not None:
        worse = RANK[alert["severity"]] > RANK[current["severity"]]
        incident = (
            (
                await connection.execute(
                    update(Incident)
                    .where(Incident.incident_id == current["incident_id"])
                    .values(
                        severity=alert["severity"] if worse else current["severity"],
                        last_alert_at=func.greatest(Incident.last_alert_at, alert["last_seen"]),
                        revision=Incident.revision + 1,
                        updated_at=func.now(),
                    )
                    .returning(*Incident.__table__.columns)
                )
            )
            .mappings()
            .one()
        )
        await _link(connection, incident["incident_id"], alert_id)
        await _record(connection, incident, Action.ALERT_ADDED, author, alert["evidence"], alert)
        return None
    if not criteria.opens(alert["rule_id"], alert["severity"]):
        return None
    text = alert["evidence"]
    if linked is not None:
        text += f" (l'attaque continue après la clôture de l'incident {linked.number})"
    return UUID(str((await _open(connection, alert, criteria, author, text))["incident_id"]))


async def advance(
    connection: AsyncConnection,
    incident_id: UUID,
    action: Action,
    author: Author,
    text: str,
    **details: Any,
) -> None:
    """Ajoute un geste à l'historique sans changer l'état de l'incident."""
    incident = (
        (
            await connection.execute(
                update(Incident)
                .where(Incident.incident_id == incident_id)
                .values(revision=Incident.revision + 1, updated_at=func.now())
                .returning(*Incident.__table__.columns)
            )
        )
        .mappings()
        .one()
    )
    await _record(connection, incident, action, author, text, **details)


async def _alert(connection: AsyncConnection, condition: Any) -> RowMapping:
    found = (await connection.execute(select(SplunkAlert).where(condition))).mappings()
    alert = found.one_or_none()
    if alert is None:
        raise IncidentError("alerte inconnue")
    return alert


# --- Gestes d'un humain ---


async def open_by_hand(
    connection: AsyncConnection, alert_key: str, criteria: Criteria, author: Author, reason: str
) -> int:
    """Ouvre un incident pour une alerte que les critères n'avaient pas retenue."""
    alert = await _alert(connection, SplunkAlert.alert_key == alert_key)
    subject = subject_of(alert)
    await connection.execute(select(func.pg_advisory_xact_lock(func.hashtextextended(subject, 2))))
    already = await connection.scalar(
        select(Incident.number)
        .join(IncidentAlert, IncidentAlert.incident_id == Incident.incident_id)
        .where(IncidentAlert.alert_id == alert["alert_id"], Incident.status != Status.CLOSED)
    )
    if already is not None:
        raise IncidentError(f"cette alerte est déjà suivie par l'incident {already}")
    return int((await _open(connection, alert, criteria, author, reason))["number"])


async def _change(
    connection: AsyncConnection,
    number: int,
    allowed: tuple[Status, ...],
    action: Action,
    author: Author,
    text: str,
    **values: Any,
) -> None:
    status = await connection.scalar(
        select(Incident.status).where(Incident.number == number).with_for_update()
    )
    if status is None:
        raise IncidentError(f"incident {number} inconnu")
    if status not in allowed:
        state = "est clos : le rouvrir d'abord" if status == Status.CLOSED else "n'est pas clos"
        raise IncidentError(f"l'incident {number} {state}")
    incident = (
        (
            await connection.execute(
                update(Incident)
                .where(Incident.number == number)
                .values(revision=Incident.revision + 1, updated_at=func.now(), **values)
                .returning(*Incident.__table__.columns)
            )
        )
        .mappings()
        .one()
    )
    await _record(connection, incident, action, author, text)


OPEN = (Status.NEW, Status.IN_PROGRESS)


async def take(connection: AsyncConnection, number: int, author: Author) -> None:
    await _change(
        connection,
        number,
        OPEN,
        Action.TAKEN,
        author,
        "Incident pris en charge",
        status=Status.IN_PROGRESS,
        assignee=author.name,
    )


async def assignable(connection: AsyncConnection) -> list[str]:
    """Comptes en service qui ont le droit de traiter un incident."""
    query = select(ConsoleUser.name).where(
        ConsoleUser.disabled_at.is_(None), ConsoleUser.role.in_(("analyst", "admin"))
    )
    return list(await connection.scalars(query.order_by(ConsoleUser.name)))


async def assign(connection: AsyncConnection, number: int, author: Author, person: str) -> None:
    """Confie l'incident à une autre personne, qui le prendra en charge quand elle commencera."""
    if person not in await assignable(connection):
        raise IncidentError(f"{person} ne peut pas traiter d'incident : compte inconnu ou fermé")
    if (await _state(connection, number)).assignee == person:
        raise IncidentError(f"l'incident {number} est déjà attribué à {person}")
    text = f"Incident attribué à {person}"
    await _change(connection, number, OPEN, Action.ASSIGNED, author, text, assignee=person)


async def prioritize(
    connection: AsyncConnection, number: int, author: Author, priority: Priority
) -> None:
    """Choisit la priorité, qui ne suivra plus la gravité."""
    current = await _state(connection, number)
    if current.priority == priority:
        raise IncidentError(f"l'incident {number} a déjà la priorité {priority}")
    before = current.priority or USUAL_PRIORITY[current.severity]
    text = (
        f"Priorité {priority} confirmée"
        if before == priority
        else f"Priorité {priority} au lieu de {before}"
    )
    await _change(connection, number, OPEN, Action.PRIORITIZED, author, text, priority=priority)


async def _state(connection: AsyncConnection, number: int) -> Any:
    """Ce qu'un geste peut changer, gardé tel quel jusqu'à la fin de la transaction."""
    columns = select(Incident.assignee, Incident.priority, Incident.severity)
    found = (
        await connection.execute(columns.where(Incident.number == number).with_for_update())
    ).one_or_none()
    if found is None:
        raise IncidentError(f"incident {number} inconnu")
    return found


async def note(connection: AsyncConnection, number: int, author: Author, text: str) -> None:
    await _change(connection, number, OPEN, Action.NOTED, author, without_secrets(text))


async def close(
    connection: AsyncConnection, number: int, author: Author, verdict: Verdict, summary: str
) -> None:
    summary = without_secrets(summary)
    await _change(
        connection,
        number,
        OPEN,
        Action.CLOSED,
        author,
        summary,
        status=Status.CLOSED,
        assignee=func.coalesce(Incident.assignee, author.name),
        verdict=verdict,
        summary=summary,
        closed_at=func.now(),
        closed_by=author.name,
    )


async def reopen(connection: AsyncConnection, number: int, author: Author, reason: str) -> None:
    await _change(
        connection,
        number,
        (Status.CLOSED,),
        Action.REOPENED,
        author,
        without_secrets(reason),
        status=Status.IN_PROGRESS,
        assignee=author.name,
        verdict=None,
        summary=None,
        closed_at=None,
        closed_by=None,
    )


def without_secrets(text: str) -> str:
    """Une note part dans Splunk : un secret recopié par mégarde n'y entre pas."""
    # Chargé ici : les détecteurs sont lourds, et le récepteur d'alertes n'en a pas besoin. La
    # console, elle, les charge à son démarrage.
    from backend.security_engine.sensitive_data import find, mask

    return mask(text, find(text))


# --- Consultation ---


@dataclass(frozen=True, slots=True)
class File:
    """Tout ce que l'on sait d'un incident."""

    incident: RowMapping
    alerts: Sequence[RowMapping]
    entries: Sequence[RowMapping]
    responses: Sequence[RowMapping]
    # Incidents plus anciens qui ont un point commun avec celui-ci, et ce point commun.
    related: Sequence[RowMapping]


class IncidentFilter(BaseModel):
    """Filtres et tri de la liste des incidents."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    state: State = "open"
    severity: Literal["critical", "high", "medium", "low"] | None = None
    priority: Priority | None = None
    # « - » : incident que personne n'a pris.
    assignee: Word | None = None
    # Titre, sujet, conclusion, ou numéro exact.
    text: Word | None = None
    sort: (
        Literal["number", "severity", "priority", "status", "assignee", "alerts", "last_alert_at"]
        | None
    ) = None
    order: Order = "desc"
    page: int = Field(default=1, ge=1, le=MAX_PAGES)


# Priorité qui vaut : celle qu'un humain a choisie, sinon celle de la gravité.
_in_force = func.coalesce(Incident.priority, case(USUAL_PRIORITY, value=Incident.severity))
_SEVERITY = case(RANK, value=Incident.severity)
_ALERTS = (
    select(func.count()).where(IncidentAlert.incident_id == Incident.incident_id).scalar_subquery()
)
_SHOWN = (
    *(column for column in Incident.__table__.columns if column.name != "priority"),
    _in_force.label("priority"),
    Incident.priority.is_not(None).label("priority_chosen"),
)
_SORTS: dict[str, ColumnElement[Any]] = {
    "number": Incident.number.expression,
    "severity": _SEVERITY,
    # P1 est la plus haute.
    "priority": case({"P1": 4, "P2": 3, "P3": 2, "P4": 1}, value=_in_force),
    "status": case({"new": 1, "in_progress": 2, "closed": 3}, value=Incident.status),
    "assignee": Incident.assignee.expression,
    "alerts": _ALERTS,
    "last_alert_at": Incident.last_alert_at.expression,
}


async def search(
    connection: AsyncConnection, wanted: IncidentFilter, size: int = PAGE_SIZE
) -> Page:
    """Incidents ouverts, les plus urgents d'abord ; ou les derniers clos ; ou tous, du dernier."""
    query = select(*_SHOWN, _ALERTS.label("alerts"))
    if wanted.state == "closed":
        query = query.where(Incident.status == Status.CLOSED)
    elif wanted.state == "open":
        query = query.where(Incident.status != Status.CLOSED)
    if wanted.severity:
        query = query.where(Incident.severity == wanted.severity)
    if wanted.priority:
        query = query.where(_in_force == wanted.priority)
    if wanted.assignee == NOBODY:
        query = query.where(Incident.assignee.is_(None))
    elif wanted.assignee:
        query = query.where(Incident.assignee == wanted.assignee)
    if wanted.text:
        texts = (Incident.title, Incident.subject, Incident.summary)
        found = [column.icontains(wanted.text, autoescape=True) for column in texts]
        if re.fullmatch("[0-9]{1,9}", wanted.text):
            found.append(Incident.number == int(wanted.text))
        query = query.where(or_(*found))
    if wanted.sort:
        query = query.order_by(ordered(_SORTS[wanted.sort], wanted.order))
    elif wanted.state == "open":
        query = query.order_by(_in_force, _SEVERITY.desc(), Incident.number)
    elif wanted.state == "closed":
        query = query.order_by(Incident.closed_at.desc())
    return await read_page(connection, query.order_by(Incident.number.desc()), wanted.page, size)


async def listing(
    connection: AsyncConnection, state: State = "open", number: int = 1, size: int = PAGE_SIZE
) -> Page:
    return await search(connection, IncidentFilter(state=state, page=number), size)


async def read(connection: AsyncConnection, number: int) -> File:
    incident = (
        (await connection.execute(select(*_SHOWN).where(Incident.number == number)))
        .mappings()
        .one_or_none()
    )
    if incident is None:
        raise IncidentError(f"incident {number} inconnu")
    alerts = (
        (
            await connection.execute(
                select(SplunkAlert)
                .join(IncidentAlert, IncidentAlert.alert_id == SplunkAlert.alert_id)
                .where(IncidentAlert.incident_id == incident["incident_id"])
                .order_by(SplunkAlert.first_seen)
            )
        )
        .mappings()
        .all()
    )
    entries = (
        (
            await connection.execute(
                select(IncidentEntry)
                .where(IncidentEntry.incident_id == incident["incident_id"])
                .order_by(IncidentEntry.revision)
            )
        )
        .mappings()
        .all()
    )
    responses = (
        (
            await connection.execute(
                select(ResponseAction)
                .where(ResponseAction.incident_id == incident["incident_id"])
                .order_by(ResponseAction.number)
            )
        )
        .mappings()
        .all()
    )
    return File(
        incident, alerts, entries, responses, await related_to(connection, incident, alerts)
    )


async def related_to(
    connection: AsyncConnection, incident: RowMapping, alerts: Sequence[RowMapping]
) -> Sequence[RowMapping]:
    """Même sujet, ou même ressource visée, dans un incident plus ancien."""
    targets = sorted({name for alert in alerts for name in alert["resources"]})
    same_subject = Incident.subject == incident["subject"]
    shared = SplunkAlert.resources.overlap(cast(targets, ARRAY(String(200))))
    query = (
        select(
            Incident.number,
            Incident.title,
            Incident.status,
            Incident.verdict,
            same_subject.label("same_subject"),
            func.bool_or(shared).label("same_resource"),
        )
        .join(IncidentAlert, IncidentAlert.incident_id == Incident.incident_id)
        .join(SplunkAlert, SplunkAlert.alert_id == IncidentAlert.alert_id)
        .where(Incident.number < incident["number"])
        .group_by(Incident.incident_id)
        .having(or_(same_subject, func.bool_or(shared)))
        .order_by(Incident.number.desc())
        .limit(MAX_RELATED)
    )
    return (await connection.execute(query)).mappings().all()
