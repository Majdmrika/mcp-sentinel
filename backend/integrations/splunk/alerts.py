"""Reçoit les alertes de Splunk et les inscrit, une seule fois chacune, dans MCP Sentinel.

Le webhook de Splunk n'est ni signé ni authentifié : il ne sert que de signal. Son contenu est
ignoré, sauf l'identifiant de recherche, et l'alerte est relue dans Splunk (SECURITY_DESIGN.md §7).
Un signal peut aussi se perdre : la liste des alertes déclenchées est relue régulièrement. Quand
une attaque dure, Splunk prévient de nouveau et l'alerte déjà inscrite est complétée.
"""

import asyncio
import contextlib
import hashlib
import json
import logging
import re
import time
from collections.abc import AsyncIterator, Callable, Iterable, Iterator, Sequence
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Annotated, Any, Literal, NamedTuple, Self
from uuid import UUID, uuid4

from fastapi import FastAPI, Request, Response
from pydantic import BaseModel, BeforeValidator, Field, ValidationError, model_validator
from sqlalchemy import Boolean, and_, func, literal_column, or_, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine
from starlette.middleware.trustedhost import TrustedHostMiddleware

from backend.database.engine import build_engine
from backend.database.models import SplunkAlert
from backend.gateway.events import EventType, SecurityEvent, Severity
from backend.gateway.journal import append
from backend.integrations.atlas.catalogue import Catalogue, load_catalogue
from backend.integrations.splunk.config import load_receiver_settings
from backend.integrations.splunk.reader import SID, SplunkReader, SplunkUnavailableError
from backend.services import incidents
from backend.services.automation import Automation, load_workflows
from backend.services.heartbeat import beating
from backend.services.incidents import Criteria

logger = logging.getLogger("backend.integrations.splunk.alerts")

CATCH_UP_SECONDS = 300
MAX_SIGNAL_BYTES = 100_000
MAX_WAITING = 100
MAX_EVIDENCE = 2000
MAX_NAMES = 100
MAX_IDS = 1000
# Lignes illisibles déjà signalées, pour ne pas répéter la même toutes les cinq minutes.
MAX_REPORTED = 1000


RULE_ID = re.compile(r"^MCP-\d{3}$")


def _as_list(value: object) -> object:
    """Splunk rend un texte pour une valeur, une liste pour plusieurs."""
    return [value] if isinstance(value, str) else value


def _clipped(value: object) -> object:
    """Indices pour l'analyste : trop longs ou trop nombreux, ils ne coûtent pas l'alerte."""
    found = _as_list(value)
    return [str(item)[:200] for item in found[:100]] if isinstance(found, list) else found


Name = Annotated[str, Field(max_length=200)]
Names = Annotated[list[Name], BeforeValidator(_as_list), Field(max_length=MAX_NAMES)]
Clues = Annotated[list[str], BeforeValidator(_clipped)]
Ids = Annotated[list[UUID], BeforeValidator(_as_list), Field(max_length=MAX_IDS)]


class Alert(BaseModel):
    """Une ligne produite par la macro ``mcp_alert``."""

    rule_id: str = Field(pattern=RULE_ID.pattern)
    rule_name: Name
    severity: Severity
    alert_key: str = Field(max_length=400)
    evidence: str = Field(max_length=MAX_EVIDENCE)
    first_seen: datetime
    last_seen: datetime
    event_count: int = Field(ge=1)
    agent_id: Names = []
    user_id: Names = []
    mcp_server: Names = []
    session_id: Ids = []
    event_ids: Ids = []
    atlas_techniques: Names = []
    attack_types: Clues = []
    tools: Clues = []
    resources: Clues = []

    @model_validator(mode="before")
    @classmethod
    def _shortened(cls, row: dict[str, Any]) -> dict[str, Any]:
        """Une attaque très étalée dépasse les limites : l'alerte en garde une partie, et le dit."""
        cut: dict[str, Any] = {}
        missing: list[str] = []
        for name, limit, word in (
            ("agent_id", MAX_NAMES, "agents"),
            ("user_id", MAX_NAMES, "personnes"),
            ("mcp_server", MAX_NAMES, "serveurs"),
            ("session_id", MAX_IDS, "sessions"),
        ):
            values = row.get(name)
            if isinstance(values, list) and len(values) > limit:
                cut[name] = values[:limit]
                missing.append(f"{limit} {word} sur {len(values)}")
        note = f" (listes coupées : {', '.join(missing)})" if missing else ""
        return row | cut | {"evidence": str(row.get("evidence"))[: MAX_EVIDENCE - len(note)] + note}

    @model_validator(mode="after")
    def _key_names_the_rule(self) -> Self:
        if not self.alert_key.startswith(f"{self.rule_id}:"):
            raise ValueError("alert_key ne correspond pas à la règle")
        return self


class Unreadable(NamedTuple):
    """Ligne qu'une règle a rendue et que Sentinel ne sait pas lire."""

    rule_id: str | None
    # Champs en cause. Leur contenu, choisi en partie par l'attaquant, n'est jamais recopié.
    fields: tuple[str, ...]
    fingerprint: str


def _sorted(rows: Iterable[dict[str, Any]]) -> tuple[list[Alert], list[Unreadable]]:
    """Sépare les alertes lisibles des autres : une ligne illisible ne coûte qu'elle-même."""
    alerts: list[Alert] = []
    lost: list[Unreadable] = []
    for row in rows:
        try:
            alerts.append(Alert.model_validate(row))
        except ValidationError as error:
            # Une incohérence entre champs n'en désigne aucun en particulier.
            found = {
                str(detail["loc"][0]) if detail["loc"] else "alert_key" for detail in error.errors()
            }
            rule = str(row.get("rule_id"))
            key = json.dumps([rule, row.get("alert_key"), sorted(found)], ensure_ascii=False)
            lost.append(
                Unreadable(
                    rule if RULE_ID.fullmatch(rule) else None,
                    tuple(sorted(found)),
                    hashlib.sha256(key.encode()).hexdigest(),
                )
            )
    return alerts, lost


def _only[T](values: list[T]) -> T | None:
    return values[0] if len(values) == 1 else None


def _contexts(
    techniques: Iterable[str], catalogue: Catalogue, **alert: Any
) -> Iterator[SecurityEvent]:
    """Un événement par technique : ce que l'on en savait à ce moment-là, et d'où."""
    for technique in dict.fromkeys(techniques):
        context = catalogue.context(technique, datetime.now(UTC).date())
        if context.status != "current":
            logger.warning(
                "Contexte incomplet pour l'alerte %s : %s", alert["alert_id"], context.status
            )
        yield SecurityEvent(
            event_type=EventType.ALERT_ENRICHED,
            threat=context.model_dump(mode="json", exclude_none=True),
            **alert,
        )


async def _changed(connection: AsyncConnection, alerts: Sequence[Alert]) -> list[Alert]:
    """Écarte d'une seule question les alertes déjà inscrites dans cet état, ou plus récentes."""
    keys = [alert.alert_key for alert in alerts]
    known = {
        row.alert_key: (row.last_seen, row.event_count)
        for row in await connection.execute(
            select(SplunkAlert.alert_key, SplunkAlert.last_seen, SplunkAlert.event_count).where(
                SplunkAlert.alert_key.in_(keys)
            )
        )
    }
    return [
        alert
        for alert in alerts
        if alert.alert_key not in known
        or (alert.last_seen, alert.event_count) > known[alert.alert_key]
    ]


async def record(
    engine: AsyncEngine,
    alerts: Sequence[Alert],
    sid: str,
    environment: str,
    catalogue: Catalogue,
    criteria: Criteria,
) -> int:
    """Inscrit les alertes nouvelles, complète celles qui continuent. Rend le nombre de nouvelles.

    Chaque alerte nouvelle est aussi journalisée, puis chaque technique d'attaque la première fois
    qu'elle y apparaît : Splunk montre ainsi ce que Sentinel a reçu et ce qu'il en savait. Une
    alerte assez grave ouvre un incident, dans la même transaction.
    """
    new = 0
    author = incidents.Author("MCP Sentinel", "alert_receiver", environment)
    async with engine.begin() as connection:
        for alert in await _changed(connection, alerts):
            explained = await connection.scalar(
                select(SplunkAlert.atlas_techniques)
                .where(SplunkAlert.alert_key == alert.alert_key)
                .with_for_update()
            )
            row = insert(SplunkAlert).values(
                alert_id=uuid4(),
                alert_key=alert.alert_key,
                rule_id=alert.rule_id,
                rule_name=alert.rule_name,
                severity=alert.severity,
                evidence=alert.evidence,
                first_seen=alert.first_seen,
                last_seen=alert.last_seen,
                event_count=alert.event_count,
                agents=alert.agent_id,
                users=alert.user_id,
                servers=alert.mcp_server,
                sessions=alert.session_id,
                event_ids=alert.event_ids,
                atlas_techniques=alert.atlas_techniques,
                attack_types=alert.attack_types,
                tools=alert.tools,
                resources=alert.resources,
                splunk_sid=sid,
            )
            continued = {
                name: row.excluded[name]
                for name in (
                    "evidence",
                    "last_seen",
                    "event_count",
                    "agents",
                    "users",
                    "servers",
                    "sessions",
                    "event_ids",
                    "atlas_techniques",
                    "attack_types",
                    "tools",
                    "resources",
                )
            }
            written = (
                await connection.execute(
                    row.on_conflict_do_update(
                        index_elements=[SplunkAlert.alert_key],
                        set_=continued | {"updated_at": func.now()},
                        # Même heure et plus d'événements : l'un d'eux est arrivé en retard.
                        where=or_(
                            row.excluded.last_seen > SplunkAlert.last_seen,
                            and_(
                                row.excluded.last_seen == SplunkAlert.last_seen,
                                row.excluded.event_count > SplunkAlert.event_count,
                            ),
                        ),
                    ).returning(
                        SplunkAlert.alert_id, literal_column("xmax = 0", Boolean).label("inserted")
                    )
                )
            ).one_or_none()
            if written is None:
                continue
            shared = {
                "source_component": "alert_receiver",
                "environment": environment,
                "correlation_id": uuid4(),
                "alert_id": written.alert_id,
                "alert_key": alert.alert_key,
                "rule_id": alert.rule_id,
                "agent_id": _only(alert.agent_id),
                "session_id": _only(alert.session_id),
            }
            if written.inserted:
                new += 1
                await append(
                    connection,
                    SecurityEvent(
                        event_type=EventType.ALERT_RECEIVED,
                        severity=alert.severity,
                        alert_status="new",
                        reason=alert.evidence,
                        user_id=_only(alert.user_id),
                        mcp_server=_only(alert.mcp_server),
                        related_events=alert.event_ids or None,
                        atlas_techniques=alert.atlas_techniques or None,
                        **shared,
                    ),
                )
            missing = [name for name in alert.atlas_techniques if name not in (explained or ())]
            await append(connection, *_contexts(missing, catalogue, **shared))
            await incidents.follow(connection, written.alert_id, criteria, author)
    return new


Outcome = Literal["recorded", "ignored", "failed"]


class Receiver:
    def __init__(
        self,
        engine: AsyncEngine,
        reader: SplunkReader,
        environment: str,
        catalogue: Catalogue,
        criteria: Criteria,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._engine = engine
        self._reader = reader
        self._environment = environment
        self._catalogue = catalogue
        self._criteria = criteria
        self._clock = clock
        self._signals: asyncio.Queue[str] = asyncio.Queue(MAX_WAITING)
        # Exécutions déjà lues. Splunk envoie un signal par alerte et les liste pendant 30 jours.
        self._done: set[str] = set()
        self._reported: set[str] = set()
        self.caught_up_at: float | None = None
        # Réveille l'automatisation, qui travaille à part : sa panne ne coûte aucune alerte.
        self.recorded = asyncio.Event()

    @property
    def healthy(self) -> bool:
        """Les alertes de Splunk ont été relues récemment."""
        return (
            self.caught_up_at is not None
            and self._clock() - self.caught_up_at < 3 * CATCH_UP_SECONDS
        )

    def signal(self, sid: str) -> bool:
        """Faux si la file est pleine ; le prochain rattrapage lira quand même l'alerte."""
        try:
            self._signals.put_nowait(sid)
        except asyncio.QueueFull:
            return False
        return True

    async def collect(self, sid: str) -> Outcome:
        if sid in self._done:
            return "recorded"
        try:
            rows = await self._reader.alerts(sid)
            if rows is None:
                logger.warning(
                    "Signal ignoré : recherche inconnue, expirée ou étrangère aux règles."
                )
                return "ignored"
            alerts, lost = _sorted(rows)
            new = await record(
                self._engine, alerts, sid, self._environment, self._catalogue, self._criteria
            )
            await self._report(lost)
        except SplunkUnavailableError as error:
            logger.warning("Alerte non lue, nouvel essai au prochain rattrapage : %s", error)
            return "failed"
        except (SQLAlchemyError, OSError) as error:
            logger.warning("Base injoignable (%s), nouvel essai plus tard", type(error).__name__)
            return "failed"
        self._done.add(sid)
        self.recorded.set()
        if new:
            logger.info("%d nouvelle(s) alerte(s) reçue(s) de Splunk", new)
        return "recorded"

    async def _report(self, lost: Iterable[Unreadable]) -> None:
        """Signale chaque ligne illisible une fois : une alerte perdue doit se voir."""
        for row in lost:
            if row.fingerprint in self._reported:
                continue
            reason = f"alerte illisible, champ(s) : {', '.join(row.fields)}"
            logger.error("Règle %s : %s", row.rule_id or "inconnue", reason)
            async with self._engine.begin() as connection:
                await append(
                    connection,
                    SecurityEvent(
                        event_type=EventType.ALERT_UNREADABLE,
                        source_component="alert_receiver",
                        environment=self._environment,
                        severity="high",
                        rule_id=row.rule_id,
                        reason=reason,
                    ),
                )
            if len(self._reported) >= MAX_REPORTED:
                self._reported.clear()
            self._reported.add(row.fingerprint)

    async def catch_up(self) -> None:
        """Lit les alertes dont le signal s'est perdu."""
        try:
            runs = await self._reader.triggered()
        except SplunkUnavailableError as error:
            logger.warning("Rattrapage impossible : %s", error)
            return
        outcomes = [await self.collect(sid) for sid in runs]
        # Splunk ne reparlera pas d'une exécution qu'il ne liste plus.
        self._done.intersection_update(runs)
        if "failed" not in outcomes:
            self.caught_up_at = self._clock()

    async def run(self) -> None:
        while True:
            await self.catch_up()
            with contextlib.suppress(TimeoutError):
                async with asyncio.timeout(CATCH_UP_SECONDS if self.caught_up_at else 30):
                    while True:
                        await self.collect(await self._signals.get())


def create_app(receiver: Receiver | None = None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        if receiver:
            yield
            return
        logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
        logging.getLogger("httpx2").setLevel(logging.WARNING)
        settings, splunk = load_receiver_settings()
        engine = build_engine(settings)
        catalogue = load_catalogue()
        workflows, unreadable = load_workflows()
        automation = Automation(engine, settings.environment, workflows, catalogue)
        await automation.report_unreadable(unreadable)
        async with (
            SplunkReader(splunk) as reader,
            beating(engine, "alert_receiver", settings.environment),
        ):
            app.state.receiver = Receiver(
                engine, reader, settings.environment, catalogue, incidents.load_criteria()
            )
            tasks = [
                asyncio.create_task(app.state.receiver.run()),
                asyncio.create_task(automation.run(app.state.receiver.recorded)),
            ]
            try:
                yield
            finally:
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
                await engine.dispose()

    app = FastAPI(lifespan=lifespan, openapi_url=None)
    app.state.receiver = receiver
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["alerts", "127.0.0.1"])

    @app.post("/alerts")
    async def signal(request: Request) -> Response:
        body = b""
        async for chunk in request.stream():
            body += chunk
            if len(body) > MAX_SIGNAL_BYTES:
                return Response(status_code=413)
        try:
            sid: Any = json.loads(body)["sid"]
        except (ValueError, KeyError, TypeError):
            sid = None
        if not (isinstance(sid, str) and SID.fullmatch(sid)):
            logger.warning("Signal refusé : identifiant de recherche absent ou invalide.")
            return Response(status_code=400)
        return Response(status_code=202 if app.state.receiver.signal(sid) else 503)

    @app.get("/health")
    async def health() -> Response:
        return Response(status_code=200 if app.state.receiver.healthy else 503)

    return app
