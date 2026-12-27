"""Recherches de la console dans Splunk, avec un compte qui lit les index du projet et rien d'autre.

La console n'envoie jamais de texte SPL venu du navigateur : elle le compose elle-même, à partir de
filtres dont chaque valeur a une forme imposée (backend/services/activity.py).
"""

import asyncio
import json
from datetime import datetime
from typing import Any, Self

import httpx2

from backend.integrations.splunk.config import ConsoleSplunkSettings
from backend.integrations.splunk.reader import APP, RULE_SEARCH, SplunkUnavailableError

# Le rôle Splunk « mcp_console » en autorise un peu plus : une page n'en épuise pas le quota.
MAX_SEARCHES = 4


class SplunkSearch:
    def __init__(
        self,
        settings: ConsoleSplunkSettings,
        transport: httpx2.AsyncBaseTransport | None = None,
    ) -> None:
        self._http = httpx2.AsyncClient(
            base_url=str(settings.rest_url).rstrip("/"),
            auth=(settings.console_user, settings.console_password.get_secret_value()),
            timeout=httpx2.Timeout(30.0, connect=3.0),
            verify=settings.tls_context() if transport is None else True,
            transport=transport,
            trust_env=False,
            follow_redirects=False,
        )
        self._hec_health = f"{str(settings.hec_url).rstrip('/')}/services/collector/health"
        self._slots = asyncio.Semaphore(MAX_SEARCHES)

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self._http.aclose()

    async def rows(
        self, spl: str, earliest: str, latest: str = "now", limit: int = 1000
    ) -> list[dict[str, Any]]:
        """Résultats d'une recherche, terminée avant de répondre."""
        form = {
            "search": spl if spl.startswith("|") else f"search {spl}",
            "exec_mode": "oneshot",
            "output_mode": "json",
            "earliest_time": earliest,
            "latest_time": latest,
            "count": str(limit),
            # Splunk abandonne lui-même une recherche trop longue.
            "max_time": "25",
        }
        async with self._slots:
            answer = await self._send("POST", f"{APP}/search/jobs", data=form)
        try:
            body = answer.json()
        except json.JSONDecodeError as error:
            raise SplunkUnavailableError("réponse illisible") from error
        failures = [m["text"] for m in body.get("messages", []) if m["type"] in {"FATAL", "ERROR"}]
        if failures:
            raise SplunkUnavailableError(f"recherche refusée : {failures[0][:200]}")
        return list(body["results"])

    async def version(self) -> str:
        info = (await self._get("/services/server/info"))["entry"][0]["content"]
        return str(info["version"])

    async def rules(self) -> list[dict[str, Any]]:
        """Règles de détection telles que Splunk les a chargées."""
        saved = await self._get(f"{APP}/saved/searches", count="0", search="MCP-")
        return [
            {
                "rule_id": entry["name"][:7],
                "name": entry["name"][8:],
                "schedule": entry["content"]["cron_schedule"],
                "enabled": not entry["content"]["disabled"],
                "scheduled": bool(entry["content"]["is_scheduled"]),
                "next_run": entry["content"].get("next_scheduled_time") or None,
            }
            for entry in saved["entry"]
            if RULE_SEARCH.fullmatch(entry["name"])
        ]

    async def runs(self) -> dict[str, dict[str, Any]]:
        """Dernière exécution terminée de chaque règle, tant que Splunk en garde la trace."""
        listed = await self._get(
            f"{APP}/search/jobs", count="500", sort_key="published", sort_dir="desc"
        )
        found: dict[str, dict[str, Any]] = {}
        for entry in listed["entry"]:
            job = entry["content"]
            if not RULE_SEARCH.fullmatch(job.get("label") or "") or not job.get("isDone"):
                continue
            run = {
                "ran_at": datetime.fromisoformat(entry["published"]),
                "seconds": round(float(job.get("runDuration") or 0), 1),
                "failed": bool(job.get("isFailed")) or job.get("dispatchState") == "FAILED",
                "results": int(job.get("resultCount") or 0),
            }
            known = found.get(job["label"][:7])
            if known is None or run["ran_at"] > known["ran_at"]:
                found[job["label"][:7]] = run
        return found

    async def hec_healthy(self) -> bool:
        """HEC accepte des événements. Cette adresse ne demande aucun jeton."""
        try:
            return (await self._http.get(self._hec_health, auth=None)).is_success
        except httpx2.TransportError:
            return False

    async def _get(self, path: str, **parameters: str) -> dict[str, Any]:
        answer = await self._send("GET", path, params={"output_mode": "json"} | parameters)
        body: dict[str, Any] = answer.json()
        return body

    async def _send(self, method: str, path: str, **options: Any) -> httpx2.Response:
        try:
            answer = await self._http.request(method, path, **options)
        except httpx2.TransportError as error:
            raise SplunkUnavailableError(type(error).__name__) from error
        if not answer.is_success:
            raise SplunkUnavailableError(f"HTTP {answer.status_code}")
        return answer
