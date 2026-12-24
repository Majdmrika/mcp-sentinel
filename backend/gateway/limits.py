"""Fenêtre glissante en mémoire. Un redémarrage de la passerelle remet les compteurs à zéro."""

import time
from collections import deque
from collections.abc import Callable, Hashable

WINDOW_SECONDS = 60.0


class SlidingWindow:
    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._hits: dict[Hashable, deque[float]] = {}

    def accept(self, key: Hashable, limit: int) -> bool:
        """Compte une demande. ``False`` si ``limit`` demandes ont déjà été acceptées en 60 s."""
        now = self._clock()
        self._forget_before(now - WINDOW_SECONDS)
        hits = self._hits.setdefault(key, deque())
        if len(hits) >= limit:
            return False
        hits.append(now)
        return True

    def count(self, key: Hashable) -> int:
        """Compte une demande sans la refuser et rend le total des 60 dernières secondes."""
        now = self._clock()
        self._forget_before(now - WINDOW_SECONDS)
        hits = self._hits.setdefault(key, deque())
        hits.append(now)
        return len(hits)

    def _forget_before(self, oldest: float) -> None:
        for key, hits in list(self._hits.items()):
            while hits and hits[0] <= oldest:
                hits.popleft()
            if not hits:
                del self._hits[key]
