"""Expéditeur : fait passer les événements du journal PostgreSQL à Splunk.

Garantie : au moins une fois. Un événement n'est marqué livré qu'après l'accusé d'indexation ; en
cas de doute, il est renvoyé. Les recherches écartent les doublons par ``event_id``.
"""

import asyncio
import logging
import random
import signal
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from sqlalchemy import func, select, text, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncEngine

from backend.database.engine import build_engine
from backend.database.models import DeliveryStatus, OutboxEvent
from backend.integrations.splunk.client import (
    ConfigurationError,
    RejectedError,
    SplunkHECClient,
    TemporaryError,
)
from backend.integrations.splunk.config import SplunkSettings, load_shipper_settings
from backend.integrations.splunk.events import to_hec

logger = logging.getLogger("backend.integrations.splunk.shipper")

MAX_EVENTS = 200
# Splunk refuse un envoi de plus de 1 Mo dans sa configuration d'origine la plus stricte.
MAX_BYTES = 800_000
MAX_IN_FLIGHT = 5
# Sans accusé après ce délai, l'envoi est considéré comme perdu et recommencé.
ACK_TIMEOUT_SECONDS = 120.0
POLL_SECONDS = 1.0
MAX_BACKOFF_SECONDS = 60.0
SUSPENDED_SECONDS = 30.0
PURGE_SECONDS = 3600.0
DRAIN_SECONDS = 15.0
# Lu par le contrôle de santé du conteneur.
STATE_FILE = Path("/tmp/shipper-state")  # noqa: S108 - tmpfs privé du conteneur


@dataclass(frozen=True, slots=True)
class Item:
    sequence: int
    body: bytes


@dataclass(frozen=True, slots=True)
class Batch:
    channel: str
    ack_id: int
    sequences: tuple[int, ...]
    sent_at: float


class Shipper:
    def __init__(
        self,
        engine: AsyncEngine,
        client: SplunkHECClient,
        settings: SplunkSettings,
        *,
        clock: Callable[[], float] = time.monotonic,
        state_file: Path | None = None,
    ) -> None:
        self._engine = engine
        self._client = client
        self._settings = settings
        self._clock = clock
        self._state_file = state_file
        self._state: str | None = None
        self._in_flight: list[Batch] = []
        self._failures = 0
        self._next_purge = clock()

    async def run(self, stop: asyncio.Event) -> None:
        while not stop.is_set():
            pause = await self.step()
            try:
                async with asyncio.timeout(pause):
                    await stop.wait()
            except TimeoutError:
                pass
        await self._drain()

    async def step(self) -> float:
        """Un tour complet. Rend le délai avant le suivant."""
        try:
            await self._collect_acks()
            sent = await self._send_pending()
            await self._purge()
        except ConfigurationError as exc:
            await self._report("suspended", str(exc))
            return SUSPENDED_SECONDS
        except (TemporaryError, SQLAlchemyError, OSError) as exc:
            self._failures += 1
            detail = str(exc) if isinstance(exc, TemporaryError) else "base de données injoignable"
            await self._report("retrying", detail)
            return self._backoff()
        self._failures = 0
        await self._report("delivering")
        return 0.0 if sent else POLL_SECONDS

    def _backoff(self) -> float:
        """Attente doublée à chaque échec, avec une part de hasard."""
        longest = min(MAX_BACKOFF_SECONDS, 2.0 ** min(self._failures, 10))
        return longest * random.uniform(0.5, 1.0)  # noqa: S311 - pas un usage cryptographique

    # --- Envoi ---

    async def _send_pending(self) -> bool:
        if len(self._in_flight) >= MAX_IN_FLIGHT:
            return False
        items = await self._pending()
        if not items:
            return False
        await self._send(items)
        return True

    async def _pending(self) -> list[Item]:
        """Plus anciens événements ni livrés, ni refusés, ni déjà partis."""
        travelling = [sequence for batch in self._in_flight for sequence in batch.sequences]
        query = (
            select(OutboxEvent.sequence, OutboxEvent.payload)
            .where(
                OutboxEvent.delivered_at.is_(None),
                OutboxEvent.rejected_at.is_(None),
                OutboxEvent.sequence.not_in(travelling),
            )
            .order_by(OutboxEvent.sequence)
            .limit(MAX_EVENTS)
        )
        async with self._engine.connect() as connection:
            rows = (await connection.execute(query)).all()
        items: list[Item] = []
        size = 0
        for row in rows:
            body = to_hec(
                row.payload, security_index=self._settings.index, source=self._settings.source
            )
            size += len(body) + 1
            if items and size > MAX_BYTES:
                break
            items.append(Item(row.sequence, body))
        return items

    async def _send(self, items: Sequence[Item]) -> None:
        """Envoie un lot. S'il contient un événement refusé, le cherche par moitiés."""
        try:
            channel, ack_id = await self._client.send(b"\n".join(item.body for item in items))
        except RejectedError as exc:
            if len(items) == 1:
                await self._reject(items[0], str(exc))
                return
            middle = len(items) // 2
            await self._send(items[:middle])
            await self._send(items[middle:])
            return
        sequences = tuple(item.sequence for item in items)
        self._in_flight.append(Batch(channel, ack_id, sequences, self._clock()))

    async def _reject(self, item: Item, reason: str) -> None:
        """Met l'événement de côté : il reste dans le journal, avec le motif."""
        logger.error("Événement %d refusé par Splunk : %s", item.sequence, reason)
        async with self._engine.begin() as connection:
            await connection.execute(
                update(OutboxEvent)
                .where(OutboxEvent.sequence == item.sequence)
                .values(rejected_at=func.now(), rejection=reason[:200])
            )

    # --- Accusés ---

    async def _collect_acks(self) -> None:
        for batch in list(self._in_flight):
            expired = self._clock() - batch.sent_at > ACK_TIMEOUT_SECONDS
            if expired:
                # Retiré avant la question : même si elle échoue, l'envoi sera recommencé.
                self._in_flight.remove(batch)
            if await self._client.is_indexed(batch.channel, batch.ack_id):
                await self._delivered(batch)
                if not expired:
                    self._in_flight.remove(batch)
            elif expired:
                logger.warning(
                    "Aucun accusé pour %d événements : ils seront renvoyés", len(batch.sequences)
                )

    async def _delivered(self, batch: Batch) -> None:
        async with self._engine.begin() as connection:
            await connection.execute(
                update(OutboxEvent)
                .where(OutboxEvent.sequence.in_(batch.sequences))
                .values(delivered_at=func.now())
            )
            await connection.execute(update(DeliveryStatus).values(last_delivery_at=func.now()))

    async def _drain(self) -> None:
        """À l'arrêt, attend les derniers accusés pour ne pas créer de doublons."""
        limit = self._clock() + DRAIN_SECONDS
        try:
            while self._in_flight and self._clock() < limit:
                await self._collect_acks()
                await asyncio.sleep(POLL_SECONDS if self._in_flight else 0)
        except (ConfigurationError, TemporaryError, SQLAlchemyError, OSError):
            logger.warning("Arrêt sans accusé : des événements seront renvoyés au démarrage")
        await self._report("stopped")

    # --- Entretien ---

    async def _purge(self) -> None:
        if self._clock() < self._next_purge:
            return
        async with self._engine.begin() as connection:
            purged = await connection.scalar(text("SELECT sentinel.purge_delivered_events()"))
        self._next_purge = self._clock() + PURGE_SECONDS
        if purged:
            logger.info("%d événements livrés depuis plus de 30 jours retirés du journal", purged)

    async def _report(self, state: str, detail: str | None = None) -> None:
        """Note l'état de l'envoi pour l'humain, la console et le contrôle de santé."""
        if self._state_file is not None:
            await asyncio.to_thread(self._state_file.write_text, state)
        if state == self._state:
            return
        level = logging.INFO if state in {"delivering", "stopped"} else logging.ERROR
        logger.log(level, "Envoi vers Splunk : %s%s", state, f" ({detail})" if detail else "")
        try:
            async with self._engine.begin() as connection:
                await connection.execute(
                    update(DeliveryStatus).values(state=state, since=func.now(), detail=detail)
                )
        except (SQLAlchemyError, OSError):
            # Le changement sera noté au tour suivant.
            return
        self._state = state


async def main() -> None:
    settings, splunk = load_shipper_settings()
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for name in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(name, stop.set)
    engine = build_engine(settings)
    try:
        async with SplunkHECClient(splunk) as client:
            await Shipper(engine, client, splunk, state_file=STATE_FILE).run(stop)
    finally:
        await engine.dispose()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    # Une ligne par requête, chaque seconde, noierait les messages utiles.
    logging.getLogger("httpx2").setLevel(logging.WARNING)
    asyncio.run(main())
