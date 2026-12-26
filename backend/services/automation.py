"""Scénarios automatiques : rassembler le contexte, prévenir l'analyste, préparer une réponse.

Chaque scénario est un fichier de ``incident_response/workflows``. Il est joué une seule fois par
incident, dans une seule transaction : tout est fait, ou rien. Une réponse qui agit sur un système
est seulement proposée (services/responses.py). Une panne ici ne coûte ni alerte, ni incident.
"""

import asyncio
import contextlib
import logging
from collections import Counter
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, Literal, Self
from uuid import UUID, uuid4

import yaml
from pydantic import BaseModel, ConfigDict, Field, StringConstraints
from sqlalchemy import RowMapping, func, insert, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from backend.database.models import (
    Incident,
    IncidentAlert,
    Notification,
    SplunkAlert,
    WorkflowRun,
)
from backend.gateway.events import EventType, SecurityEvent
from backend.gateway.journal import append
from backend.integrations.atlas.catalogue import Catalogue
from backend.services import responses
from backend.services.incidents import RANK, Action, Author, RuleId, Status, advance, related_to
from backend.services.labels import SEVERITIES, STATUSES, VERDICTS

logger = logging.getLogger("backend.services.automation")

DIRECTORY = Path(__file__).parents[2] / "incident_response" / "workflows"
PERIOD_SECONDS = 30
# Les alertes d'une même attaque arrivent groupées : un seul message les réunit.
SETTLE_SECONDS = 3
MAX_ATTEMPTS = 3
MAX_CASES = 3
MAX_TECHNIQUES = 5

Message = Annotated[str, StringConstraints(min_length=1, max_length=300)]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class When(_Strict):
    """Conditions à réunir, lues dans l'état de l'incident. Aucune condition : tout incident."""

    minimum_severity: Literal["low", "medium", "high", "critical"] = "low"
    rules: frozenset[RuleId] = frozenset()
    subject: Literal["any", "agent"] = "any"
    unattended_minutes: int | None = Field(default=None, ge=1, le=60 * 24 * 7)


class Enrich(_Strict):
    enrich: Literal[True]


class Notify(_Strict):
    notify: Message


class Propose(_Strict):
    propose: responses.Kind
    reason: Message


class Workflow(_Strict):
    version: Literal[1]
    name: Annotated[str, StringConstraints(pattern=r"^[a-z][a-z-]{0,59}$")]
    description: Message
    when: When
    steps: list[Enrich | Notify | Propose] = Field(min_length=1, max_length=10)

    @classmethod
    def load(cls, path: Path) -> Self:
        workflow = cls.model_validate(yaml.safe_load(path.read_bytes()))
        if workflow.name != path.stem:
            raise ValueError("le nom du scénario n'est pas celui de son fichier")
        if workflow.when.subject != "agent" and any(
            isinstance(step, Propose) for step in workflow.steps
        ):
            raise ValueError("cette réponse vise un agent : préciser « subject: agent »")
        return workflow

    def due(self, incident: RowMapping, now: datetime) -> bool:
        when = self.when
        if (
            self.name in incident["played"]
            or RANK[incident["severity"]] < RANK[when.minimum_severity]
        ):
            return False
        if when.rules and not when.rules.intersection(incident["rules"]):
            return False
        if when.subject == "agent" and not incident["subject"].startswith("agent:"):
            return False
        return when.unattended_minutes is None or (
            incident["status"] == Status.NEW
            and now - incident["opened_at"] >= timedelta(minutes=when.unattended_minutes)
        )


def load_workflows(directory: Path = DIRECTORY) -> tuple[list[Workflow], list[str]]:
    """Scénarios lisibles, et noms des fichiers qui ne le sont pas."""
    workflows, unreadable = [], []
    for path in sorted(directory.glob("*.yaml")):
        try:
            workflows.append(Workflow.load(path))
        except (OSError, ValueError, yaml.YAMLError) as error:
            logger.error("Scénario %s illisible : %s", path.name, type(error).__name__)
            unreadable.append(path.stem)
    return workflows, unreadable


class Automation:
    def __init__(
        self,
        engine: AsyncEngine,
        environment: str,
        workflows: Sequence[Workflow],
        catalogue: Catalogue,
    ) -> None:
        self._engine = engine
        self._environment = environment
        self._workflows = workflows
        self._catalogue = catalogue
        self._author = Author("MCP Sentinel", "automation", environment)
        self._failures: Counter[UUID] = Counter()

    async def report_unreadable(self, names: Sequence[str]) -> None:
        async with self._engine.begin() as connection:
            for name in names:
                await self._fail(connection, f"Scénario illisible : {name}", {"workflow": name})

    async def play(self, now: datetime | None = None) -> int:
        """Joue les scénarios en attente. Rend le nombre d'incidents traités."""
        async with self._engine.connect() as connection:
            incidents = await _open_incidents(connection)
        treated = 0
        for incident in incidents:
            moment = now or datetime.now(UTC)
            if not any(workflow.due(incident, moment) for workflow in self._workflows):
                continue
            try:
                async with self._engine.begin() as connection:
                    await self._treat(connection, incident["incident_id"], moment)
                treated += 1
            except (SQLAlchemyError, OSError, ValueError, KeyError) as error:
                await self._failed(incident, moment, error)
        return treated

    async def _treat(self, connection: AsyncConnection, incident_id: UUID, now: datetime) -> None:
        # Verrou, puis relecture : un autre geste a pu changer l'incident depuis la liste.
        await connection.execute(
            select(Incident.incident_id)
            .where(Incident.incident_id == incident_id)
            .with_for_update()
        )
        found = await _open_incidents(connection, incident_id)
        messages = []
        for incident in found:
            for workflow in self._workflows:
                if not workflow.due(incident, now):
                    continue
                for step in workflow.steps:
                    if isinstance(step, Enrich):
                        await self._enrich(connection, incident, workflow.name, now)
                    elif isinstance(step, Notify):
                        messages.append(step.notify)
                    else:
                        await responses.propose(
                            connection,
                            incident_id,
                            step.propose,
                            incident["subject"].partition(":")[2],
                            step.reason,
                            workflow.name,
                            self._author,
                        )
                await _mark(connection, incident_id, workflow.name, "completed")
            if messages:
                await self._notify(connection, incident, " ".join(messages))

    async def _enrich(
        self, connection: AsyncConnection, incident: RowMapping, workflow: str, now: datetime
    ) -> None:
        """Ce que MCP Sentinel sait déjà : cas proches et techniques publiées."""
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
        cases = [
            f"incident {row['number']} (même {'sujet' if row['same_subject'] else 'ressource'}, "
            f"{VERDICTS[row['verdict']] if row['verdict'] else STATUSES[row['status']]})"
            for row in await related_to(connection, incident, alerts)
        ]
        names = dict.fromkeys(name for alert in alerts for name in alert["atlas_techniques"])
        techniques = []
        for name in list(names)[:MAX_TECHNIQUES]:
            known = self._catalogue.context(name, now.date())
            title = f" {known.technique_name}" if known.technique_name else ""
            techniques.append(f"{name}{title}, {known.case_count or 0} cas publié(s)")
        text = "Déjà vu : " + (", ".join(cases[:MAX_CASES]) or "aucun incident en rapport")
        if len(cases) > MAX_CASES:
            text += f" et {len(cases) - MAX_CASES} autre(s)"
        text += ". MITRE ATLAS : " + (" ; ".join(techniques) or "aucune technique relevée")
        text += ". Ce contexte ne prouve pas une compromission."
        await advance(
            connection,
            incident["incident_id"],
            Action.ENRICHED,
            self._author,
            text,
            workflow=workflow,
        )

    async def _notify(
        self, connection: AsyncConnection, incident: RowMapping, message: str
    ) -> None:
        text = (
            f"Incident {incident['number']}, gravité {SEVERITIES[incident['severity']]} :"
            f" {incident['title']}. {message}"
        )
        await connection.execute(
            insert(Notification)
            .values(
                incident_id=incident["incident_id"], severity=incident["severity"], message=text
            )
            .inline()
        )
        await advance(connection, incident["incident_id"], Action.NOTIFIED, self._author, message)

    async def _failed(self, incident: RowMapping, now: datetime, error: Exception) -> None:
        """Réessaie quelques fois, puis renonce en le disant à l'analyste et à Splunk."""
        incident_id, number = incident["incident_id"], incident["number"]
        self._failures[incident_id] += 1
        logger.error("Automatisation de l'incident %s : %s", number, type(error).__name__)
        if self._failures[incident_id] < MAX_ATTEMPTS:
            return
        text = f"Automatisation en échec pour l'incident {number} : à traiter à la main"
        try:
            async with self._engine.begin() as connection:
                for workflow in self._workflows:
                    if workflow.due(incident, now):
                        await _mark(connection, incident_id, workflow.name, "failed")
                await connection.execute(
                    insert(Notification)
                    .values(incident_id=incident_id, severity=incident["severity"], message=text)
                    .inline()
                )
                await self._fail(connection, text, {"id": str(incident_id), "number": number})
        except (SQLAlchemyError, OSError):
            # Base injoignable : rien n'est perdu, l'incident sera repris au prochain passage.
            return
        del self._failures[incident_id]

    async def _fail(
        self, connection: AsyncConnection, reason: str, incident: dict[str, object]
    ) -> None:
        await append(
            connection,
            SecurityEvent(
                event_type=EventType.WORKFLOW_FAILED,
                source_component="automation",
                environment=self._environment,
                correlation_id=UUID(str(incident["id"])) if "id" in incident else uuid4(),
                severity="high",
                reason=reason,
                incident=incident,
            ),
        )

    async def run(self, awake: asyncio.Event) -> None:
        """``awake`` : une alerte vient d'arriver, ne pas attendre le prochain passage."""
        while True:
            try:
                await self.play()
            except (SQLAlchemyError, OSError) as error:
                logger.warning(
                    "Base injoignable (%s), nouvel essai plus tard", type(error).__name__
                )
            with contextlib.suppress(TimeoutError):
                async with asyncio.timeout(PERIOD_SECONDS):
                    await awake.wait()
                await asyncio.sleep(SETTLE_SECONDS)
            awake.clear()


async def _open_incidents(
    connection: AsyncConnection, only: UUID | None = None
) -> Sequence[RowMapping]:
    rules = (
        select(func.array_agg(SplunkAlert.rule_id.distinct()))
        .join(IncidentAlert, IncidentAlert.alert_id == SplunkAlert.alert_id)
        .where(IncidentAlert.incident_id == Incident.incident_id)
        .scalar_subquery()
    )
    played = (
        select(func.coalesce(func.array_agg(WorkflowRun.workflow), []))
        .where(WorkflowRun.incident_id == Incident.incident_id)
        .scalar_subquery()
    )
    query = (
        select(Incident, rules.label("rules"), played.label("played"))
        .where(Incident.status != Status.CLOSED)
        .order_by(Incident.number)
    )
    if only is not None:
        query = query.where(Incident.incident_id == only)
    return (await connection.execute(query)).mappings().all()


async def _mark(connection: AsyncConnection, incident_id: UUID, workflow: str, status: str) -> None:
    await connection.execute(
        insert(WorkflowRun)
        .values(incident_id=incident_id, workflow=workflow, status=status)
        .inline()
    )
