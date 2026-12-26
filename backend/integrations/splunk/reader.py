"""Lecture des alertes par l'API REST de Splunk, avec un compte qui n'a accès à aucun index.

Il lit seulement les résultats des règles « MCP-… », déjà calculés par le planificateur.
"""

import logging
import re
from collections.abc import AsyncIterator
from typing import Any, Self

import httpx2

from backend.integrations.splunk.config import ReaderSettings

logger = logging.getLogger(__name__)

APP = "/servicesNS/nobody/mcp_sentinel"
RULE_SEARCH = re.compile(r"MCP-\d{3} [\w -]{1,60}")
SID = re.compile(r"[\w.@-]{1,200}", re.ASCII)
PAGE = 1000
# Au-delà, une règle ou une liste d'exécutions est anormale : la lecture s'arrête et le dit.
MAX_PAGES = 20


class SplunkUnavailableError(Exception):
    """Splunk ne répond pas, ou refuse le compte. Le message ne contient aucun secret."""


class SplunkReader:
    def __init__(
        self, settings: ReaderSettings, transport: httpx2.AsyncBaseTransport | None = None
    ) -> None:
        self._http = httpx2.AsyncClient(
            base_url=str(settings.rest_url).rstrip("/"),
            auth=(settings.reader_user, settings.reader_password.get_secret_value()),
            timeout=httpx2.Timeout(15.0, connect=5.0),
            verify=settings.tls_context() if transport is None else True,
            transport=transport,
            trust_env=False,
            follow_redirects=False,
        )

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self._http.aclose()

    async def alerts(self, sid: str) -> list[dict[str, Any]] | None:
        """Résultats d'une exécution de règle. ``None`` : inconnue, expirée, ou pas une règle."""
        if not SID.fullmatch(sid):
            return None
        job = await self._get(f"{APP}/search/v2/jobs/{sid}")
        if job is None:
            return None
        content = job["entry"][0]["content"]
        label = content.get("label") or ""
        if not (content.get("isSavedSearch") and RULE_SEARCH.fullmatch(label)):
            return None
        if not content.get("isDone"):
            raise SplunkUnavailableError(f"{label} n'est pas terminée")
        rows = [row async for row in self._pages(f"{APP}/search/v2/jobs/{sid}/results", "results")]
        # Splunk annonçait des lignes : leur absence veut dire qu'il vient de les effacer.
        return None if not rows and content.get("resultCount") else rows

    async def triggered(self) -> list[str]:
        """Exécutions de règle qui ont levé une alerte, les plus récentes d'abord.

        Splunk les garde 30 jours : une alerte manquée pendant un arrêt se retrouve ici.
        """
        pages = self._pages(
            f"{APP}/alerts/fired_alerts/-", "entry", sort_key="trigger_time", sort_dir="desc"
        )
        entries = [entry["content"] async for entry in pages]
        sids = (e["sid"] for e in entries if RULE_SEARCH.fullmatch(e["savedsearch_name"]))
        return list(dict.fromkeys(sids))

    async def _pages(self, path: str, field: str, **parameters: Any) -> AsyncIterator[Any]:
        for number in range(MAX_PAGES):
            answer = await self._get(path, count=PAGE, offset=number * PAGE, **parameters)
            items = (answer or {}).get(field, [])
            for item in items:
                yield item
            if len(items) < PAGE:
                return
        logger.error("Liste trop longue, lue en partie : %s", path.rpartition("/")[2])

    async def _get(self, path: str, **parameters: Any) -> dict[str, Any] | None:
        try:
            answer = await self._http.get(path, params={"output_mode": "json"} | parameters)
        except httpx2.TransportError as error:
            raise SplunkUnavailableError(type(error).__name__) from error
        if answer.status_code == httpx2.codes.NOT_FOUND:
            return None
        if answer.status_code != httpx2.codes.OK:
            raise SplunkUnavailableError(f"HTTP {answer.status_code}")
        body: dict[str, Any] = answer.json()
        return body
