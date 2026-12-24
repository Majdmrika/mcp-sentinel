"""Collecteur HEC simulé, avec les pannes que le vrai Splunk peut connaître.

Il ne prouve pas l'intégration : les tests avec le vrai Splunk s'en chargent.
"""

import json
from typing import Any
from uuid import uuid4

import httpx2

# Fabriqué à chaque exécution : aucun jeton, même faux, ne figure dans le dépôt.
TOKEN = str(uuid4())


class FakeSplunk:
    def __init__(self) -> None:
        self.indexed: list[dict[str, Any]] = []
        self.requests: list[httpx2.Request] = []
        # Réponse imposée à tous les envois : (statut, code HEC), ou panne réseau.
        self.failure: tuple[int, int] | httpx2.TransportError | None = None
        self.acknowledges = True
        self.poison: str | None = None
        # Par canal : événements reçus, pas encore écrits sur disque.
        self._waiting: dict[str, list[list[dict[str, Any]]]] = {}

    @property
    def transport(self) -> httpx2.MockTransport:
        return httpx2.MockTransport(self._handle)

    @property
    def event_ids(self) -> list[str]:
        """Événements du journal indexés, sans les constats des détecteurs."""
        events = [item["event"] for item in self.indexed]
        return [event["event_id"] for event in events if "parent_event_id" not in event]

    def restart(self) -> None:
        """Perd ce qui n'était pas sur disque, oublie les canaux et repart de l'accusé zéro."""
        self._waiting.clear()

    def _handle(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        if isinstance(self.failure, httpx2.TransportError):
            raise self.failure
        if self.failure is not None:
            status, code = self.failure
            return httpx2.Response(status, json={"text": "panne simulée", "code": code})
        if request.headers["authorization"] != f"Splunk {TOKEN}":
            return httpx2.Response(403, json={"text": "Invalid token", "code": 4})
        channel = request.headers["x-splunk-request-channel"]
        if request.url.path == "/services/collector/ack":
            return self._acks(channel, json.loads(request.content)["acks"])
        assert request.url.path == "/services/collector/event"
        if self.poison and self.poison in request.content.decode():
            return httpx2.Response(400, json={"text": "Invalid data format", "code": 6})
        requests = self._waiting.setdefault(channel, [])
        requests.append([json.loads(line) for line in request.content.splitlines()])
        return httpx2.Response(200, json={"text": "Success", "code": 0, "ackId": len(requests) - 1})

    def _acks(self, channel: str, wanted: list[int]) -> httpx2.Response:
        requests = self._waiting.get(channel, [])
        acks = {}
        for number in wanted:
            known = self.acknowledges and number < len(requests)
            if known:
                self.indexed += requests[number]
            acks[str(number)] = known
        return httpx2.Response(200, json={"acks": acks})
