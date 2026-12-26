"""Analyses de contenu, une à la fois et chacun son tour.

Ce calcul occupe un cœur entier. Dans Python, plusieurs fils ne l'accélèrent pas : ils se gênent
(172 analyses par seconde avec un fil, 15 avec dix), et des réponses légitimes dépassaient alors
leur délai.
"""

import logging
from collections import defaultdict
from collections.abc import Callable

import anyio

logger = logging.getLogger("backend.gateway.turns")

INSPECTION_TIMEOUT_SECONDS = 2.0
# Attente comprise. Au-delà, la passerelle est débordée : l'appel est refusé.
WAITING_TIMEOUT_SECONDS = 10.0


class Turns:
    def __init__(self) -> None:
        self._running = anyio.Lock()
        # Un agent n'a qu'une analyse en attente : il ne peut pas remplir la file à lui seul.
        self._turn_of: defaultdict[str, anyio.Lock] = defaultdict(anyio.Lock)

    async def run[T](self, agent_id: str, inspect: Callable[[], T]) -> T | None:
        """Résultat d'une analyse faite hors de la boucle principale, ou ``None`` si elle échoue."""
        try:
            with anyio.fail_after(WAITING_TIMEOUT_SECONDS):
                async with self._turn_of[agent_id], self._running:
                    with anyio.fail_after(INSPECTION_TIMEOUT_SECONDS):
                        return await anyio.to_thread.run_sync(inspect, abandon_on_cancel=True)
        except Exception:
            logger.exception("Inspection impossible")
            return None
