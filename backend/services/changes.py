"""Annonce aux consoles ouvertes ce qui vient de changer dans la base.

PostgreSQL le dit lui-même, par ses déclencheurs (migration 0012) : un geste fait en ligne de
commande, une alerte reçue ou une réponse préparée s'annoncent donc comme un geste de la console.
Seul un nom circule, « alerts » ou « incident:34 ». Chaque navigateur relit ensuite l'API.
"""

import asyncio
import logging
import re
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from typing import Any

import asyncpg  # type: ignore[import-untyped]
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncEngine

logger = logging.getLogger(__name__)

CHANNEL = "sentinel_changes"
# Tout rôle de la base peut écrire sur ce canal : un nom inattendu n'est jamais relayé.
KNOWN = re.compile(
    r"alerts|incidents|responses|notifications|approvals|quarantines|policies|tokens|delivery"
    r"|incident:[0-9]{1,18}"
)
# Des annonces ont pu se perdre : il faut tout relire.
EVERYTHING = "everything"
LOST = (SQLAlchemyError, asyncpg.PostgresError, asyncpg.InterfaceError, OSError)
RETRY_SECONDS = 5.0
CHECK_SECONDS = 30.0
# Un incident de plus dans la même seconde n'apprend rien : autant tout relire.
MAX_WAITING = 50


class Listener:
    """Ce qu'un navigateur n'a pas encore appris. Un même nom n'y figure qu'une fois."""

    def __init__(self) -> None:
        self._names: set[str] = set()
        self._some = asyncio.Event()

    def tell(self, name: str) -> None:
        if len(self._names) >= MAX_WAITING:
            self._names.clear()
            name = EVERYTHING
        self._names.add(name)
        self._some.set()

    async def next(self, wait: float) -> list[str]:
        """Noms annoncés depuis la dernière fois. Vide si rien n'est venu pendant ``wait`` s."""
        with suppress(TimeoutError):
            async with asyncio.timeout(wait):
                await self._some.wait()
        names = [EVERYTHING] if EVERYTHING in self._names else sorted(self._names)
        self._names.clear()
        self._some.clear()
        return names


class Changes:
    def __init__(self) -> None:
        self._listeners: set[Listener] = set()

    @asynccontextmanager
    async def heard(self) -> AsyncIterator[Listener]:
        listener = Listener()
        self._listeners.add(listener)
        try:
            yield listener
        finally:
            self._listeners.discard(listener)

    def tell(self, name: str) -> None:
        for listener in self._listeners:
            listener.tell(name)

    async def follow(self, engine: AsyncEngine) -> None:
        """Écoute PostgreSQL jusqu'à l'arrêt de la console, et reprend après chaque coupure."""
        while True:
            try:
                await self._listen(engine)
            except LOST as error:
                logger.warning("Annonces interrompues : %s", type(error).__name__)
            await asyncio.sleep(RETRY_SECONDS)

    async def _listen(self, engine: AsyncEngine) -> None:
        def received(_: Any, _pid: int, _channel: str, name: object) -> None:
            if isinstance(name, str) and KNOWN.fullmatch(name):
                self.tell(name)

        async with engine.connect() as connection:
            driver = (await connection.get_raw_connection()).driver_connection
            if driver is None:  # exclu : la connexion vient d'être ouverte
                raise OSError("connexion fermée")
            cut = asyncio.Event()
            driver.add_termination_listener(lambda _: cut.set())
            await driver.add_listener(CHANNEL, received)
            try:
                # Ce qui a changé avant l'écoute, ou pendant une coupure, n'a pas été annoncé.
                self.tell(EVERYTHING)
                while not cut.is_set():
                    with suppress(TimeoutError):
                        async with asyncio.timeout(CHECK_SECONDS):
                            await cut.wait()
                            break
                    # Une liaison coupée net ne prévient pas : elle ne répond simplement plus.
                    await driver.execute("SELECT 1")
            finally:
                # Cette connexion a servi à écouter : elle ne retourne pas parmi les autres.
                await connection.invalidate()
        raise OSError("liaison coupée")


@asynccontextmanager
async def following(changes: Changes, engine: AsyncEngine) -> AsyncIterator[None]:
    """Écoute la base tant que la console est ouverte."""
    task = asyncio.create_task(changes.follow(engine))
    try:
        yield
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
