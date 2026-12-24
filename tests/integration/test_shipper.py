"""Envoi du journal vers Splunk : aucune perte, quelle que soit la panne.

PostgreSQL est réel, avec le vrai rôle de l'expéditeur. Splunk est simulé.
"""

import os
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Any

import httpx2
import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine

from backend.core.config import Settings
from backend.database.engine import build_engine
from backend.gateway import admin
from backend.gateway.config import GatewaySettings
from backend.gateway.events import EventType, SecurityEvent
from backend.gateway.journal import append
from backend.integrations.splunk.client import SplunkHECClient
from backend.integrations.splunk.config import SplunkSettings
from backend.integrations.splunk.shipper import ACK_TIMEOUT_SECONDS, MAX_EVENTS, Shipper
from tests.fake_splunk import TOKEN, FakeSplunk


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


class Bench:
    """Un expéditeur, son journal et un faux Splunk."""

    def __init__(self, owner: AsyncEngine, engine: AsyncEngine, state_file: Path) -> None:
        self.owner = owner
        self.engine = engine
        self.splunk = FakeSplunk()
        self.clock = Clock()
        self.state_file = state_file
        self._settings = SplunkSettings.model_validate({"hec_token": TOKEN})
        self.client = SplunkHECClient(self._settings, self.splunk.transport)
        self.start()

    def start(self) -> None:
        """Expéditeur neuf : il ne sait rien des envois précédents."""
        self.shipper = Shipper(
            self.engine, self.client, self._settings, clock=self.clock, state_file=self.state_file
        )

    async def sql(self, statement: str, **values: Any) -> list[tuple[Any, ...]]:
        async with self.owner.begin() as connection:
            result = await connection.execute(text(statement), values)
            return [tuple(row) for row in result] if result.returns_rows else []

    async def write(self, count: int, **fields: Any) -> list[str]:
        events = [
            SecurityEvent.model_validate(
                {"environment": "test", "event_type": EventType.TOOLS_LISTED} | fields
            )
            for _ in range(count)
        ]
        async with self.owner.begin() as connection:
            await append(connection, *events)
        return [str(event.event_id) for event in events]

    async def turn(self, times: int = 1) -> float:
        pause = 0.0
        for _ in range(times):
            pause = await self.shipper.step()
        return pause

    async def pending(self) -> int:
        query = (
            "SELECT count(*) FROM sentinel.event_outbox "
            "WHERE delivered_at IS NULL AND rejected_at IS NULL"
        )
        return int((await self.sql(query))[0][0])

    async def status(self) -> tuple[Any, ...]:
        return (await self.sql("SELECT state, detail FROM sentinel.delivery_status"))[0]


@pytest.fixture(scope="module", autouse=True)
def database(settings: Settings) -> Iterator[None]:
    config = Config(str(Path(__file__).parents[2] / "alembic.ini"))
    command.upgrade(config, "head")
    yield
    command.downgrade(config, "base")


@pytest.fixture
async def bench(settings: Settings, tmp_path: Path) -> AsyncIterator[Bench]:
    shipper = settings.model_copy(
        update={
            "database_user": "sentinel_shipper",
            "database_password": type(settings.database_password)(
                os.environ["TEST_SHIPPER_PASSWORD"]
            ),
        }
    )
    owner, engine = build_engine(settings), build_engine(shipper)
    made = Bench(owner, engine, tmp_path / "state")
    await made.sql("DELETE FROM sentinel.event_outbox")
    yield made
    await made.client.__aexit__()
    await engine.dispose()
    await owner.dispose()


async def test_events_leave_the_journal_only_once_indexed(bench: Bench) -> None:
    written = await bench.write(3)
    bench.splunk.acknowledges = False
    await bench.turn(3)
    # Reçus par Splunk, mais pas encore sur son disque : ils restent dus.
    assert await bench.pending() == 3
    bench.splunk.acknowledges = True
    await bench.turn()
    assert await bench.pending() == 0
    assert bench.splunk.event_ids == written
    assert await bench.status() == ("delivering", None)
    assert bench.state_file.read_text() == "delivering"


async def test_many_events_travel_in_order_and_once(bench: Bench) -> None:
    written = await bench.write(MAX_EVENTS * 2 + 5)
    await bench.turn(6)
    assert bench.splunk.event_ids == written
    assert await bench.pending() == 0


async def test_event_committed_late_is_not_skipped(bench: Bench) -> None:
    """Le numéro d'ordre est attribué avant la validation : un petit numéro peut arriver après."""
    async with bench.owner.begin() as slow:
        late = SecurityEvent(environment="test", event_type=EventType.TOOLS_LISTED)
        await append(slow, late)
        written = await bench.write(2)
        await bench.turn(2)
        assert bench.splunk.event_ids == written
    await bench.turn(2)
    assert bench.splunk.event_ids == [*written, str(late.event_id)]


@pytest.mark.parametrize("failure", [httpx2.ConnectError("arrêté"), (503, 9), (429, 26)])
async def test_outage_delays_events_without_losing_any(
    bench: Bench, failure: httpx2.TransportError | tuple[int, int]
) -> None:
    bench.splunk.failure = failure
    written = await bench.write(4)
    pauses = [await bench.turn() for _ in range(12)]
    assert (await bench.status())[0] == "retrying"
    assert await bench.pending() == 4
    # L'attente grandit, sans jamais dépasser une minute.
    assert pauses[0] <= 2
    assert 30 <= pauses[-1] <= 60
    bench.splunk.failure = None
    await bench.turn(2)
    assert bench.splunk.event_ids == written
    assert (await bench.status())[0] == "delivering"


async def test_what_splunk_lost_while_restarting_is_sent_again(bench: Bench) -> None:
    written = await bench.write(2)
    await bench.turn()
    bench.splunk.restart()
    later = await bench.write(1)
    await bench.turn(3)
    # Le nouvel envoi porte le même numéro d'accusé que l'envoi perdu : pas de confusion.
    assert bench.splunk.event_ids == later
    assert await bench.pending() == 2
    bench.clock.now += ACK_TIMEOUT_SECONDS + 1
    await bench.turn(3)
    assert bench.splunk.event_ids == later + written
    assert await bench.pending() == 0


async def test_acknowledgments_refused_forever_do_not_block_the_queue(bench: Bench) -> None:
    written = await bench.write(1)
    await bench.turn()
    bench.splunk.failure = (400, 11)
    bench.clock.now += ACK_TIMEOUT_SECONDS + 1
    await bench.turn()
    bench.splunk.restart()
    bench.splunk.failure = None
    await bench.turn(2)
    assert bench.splunk.event_ids == written


async def test_restarted_shipper_sends_again_with_the_same_identifiers(bench: Bench) -> None:
    written = await bench.write(2)
    bench.splunk.acknowledges = False
    await bench.turn()
    bench.start()
    bench.splunk.acknowledges = True
    await bench.turn(2)
    # Au pire un doublon, repérable par son identifiant ; jamais une perte.
    assert set(bench.splunk.event_ids) == set(written)


async def test_one_refused_event_does_not_hold_the_others(bench: Bench) -> None:
    before = await bench.write(5)
    (refused,) = await bench.write(1, reason="contenu-refuse")
    after = await bench.write(5)
    bench.splunk.poison = "contenu-refuse"
    await bench.turn(3)
    assert sorted(bench.splunk.event_ids) == sorted(before + after)
    # Il reste dans le journal, avec le motif.
    query = "SELECT event_id, rejection FROM sentinel.event_outbox WHERE rejected_at IS NOT NULL"
    ((event_id, reason),) = await bench.sql(query)
    assert (str(event_id), reason) == (refused, "HTTP 400, code HEC 6")
    shown = await admin.delivery_status(bench.owner)
    assert "Refusés par Splunk : 1\n  1 : HTTP 400, code HEC 6\n" in shown
    # Un humain peut demander un nouvel envoi, une fois la cause corrigée. Son acte est journalisé.
    bench.splunk.poison = None
    gateway = GatewaySettings.model_validate({"database_password": "x" * 16})
    assert await admin.retry_rejected(bench.owner, gateway, "test", "corrigé") == 1
    await bench.turn(2)
    assert refused in bench.splunk.event_ids
    assert bench.splunk.indexed[-1]["event"]["event_type"] == "mcp_events_requeued"
    assert "En attente : 0\nRefusés par Splunk : 0" in await admin.delivery_status(bench.owner)


async def test_wrong_token_suspends_sending_and_keeps_everything(bench: Bench) -> None:
    await bench.write(2)
    bench.splunk.failure = (403, 4)
    await bench.turn(3)
    assert await bench.pending() == 2
    assert await bench.status() == ("suspended", "HTTP 403, code HEC 4")
    assert bench.state_file.read_text() == "suspended"
    # Une fois le jeton corrigé, l'envoi reprend sans redémarrage.
    bench.splunk.failure = None
    await bench.turn(2)
    assert await bench.pending() == 0


async def test_database_outage_is_survived(bench: Bench, monkeypatch: pytest.MonkeyPatch) -> None:
    async def unreachable() -> bool:
        raise ConnectionRefusedError

    written = await bench.write(1)
    with monkeypatch.context() as patch:
        patch.setattr(bench.shipper, "_send_pending", unreachable)
        await bench.turn()
        assert await bench.status() == ("retrying", "base de données injoignable")
    await bench.turn(2)
    assert bench.splunk.event_ids == written


async def test_old_delivered_events_are_purged_and_nothing_else(bench: Bench) -> None:
    await bench.write(3)
    await bench.turn(2)
    await bench.write(1)
    old = "recorded_at = now() - interval '31 days'"
    await bench.sql(
        f"UPDATE sentinel.event_outbox SET {old} "  # noqa: S608
        "WHERE delivered_at IS NULL OR sequence = (SELECT min(sequence) FROM sentinel.event_outbox)"
    )
    bench.splunk.acknowledges = False
    bench.clock.now += 3601
    await bench.turn()
    # Partis : l'ancien événement livré. Restent : deux livrés récents et l'ancien non livré.
    rows = await bench.sql("SELECT delivered_at IS NULL FROM sentinel.event_outbox")
    assert sorted(row[0] for row in rows) == [False, False, True]


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE sentinel.event_outbox SET payload = '{}'",
        "UPDATE sentinel.event_outbox SET recorded_at = now() - interval '1 year'",
        "DELETE FROM sentinel.event_outbox",
        "TRUNCATE sentinel.event_outbox",
        "SELECT * FROM sentinel.approvals",
        "SELECT * FROM sentinel.agent_tokens",
        "INSERT INTO sentinel.event_outbox (event_id, payload) VALUES (gen_random_uuid(), '{}')",
    ],
)
async def test_shipper_can_neither_forge_nor_erase_the_journal(
    bench: Bench, statement: str
) -> None:
    with pytest.raises(DBAPIError, match="permission denied"):
        async with bench.engine.begin() as connection:
            await connection.execute(text(statement))


async def test_gateway_cannot_mark_an_event_as_delivered(bench: Bench, settings: Settings) -> None:
    await bench.write(1)
    gateway = build_engine(
        settings.model_copy(
            update={
                "database_user": "sentinel_gateway",
                "database_password": type(settings.database_password)(
                    os.environ["TEST_GATEWAY_PASSWORD"]
                ),
            }
        )
    )
    try:
        for statement in (
            "UPDATE sentinel.event_outbox SET delivered_at = now()",
            "SELECT sentinel.purge_delivered_events()",
        ):
            with pytest.raises(DBAPIError, match="permission denied"):
                async with gateway.begin() as connection:
                    await connection.execute(text(statement))
    finally:
        await gateway.dispose()
