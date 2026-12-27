"""Console montée pour un test : la vraie application, avec des voisins choisis par le test."""

import json
from collections.abc import Callable
from typing import Any
from urllib.parse import parse_qs

import httpx2
from fastapi import FastAPI

from backend.api.app import create_app
from backend.api.config import ConsoleSettings
from backend.core.config import Settings
from backend.integrations.splunk.config import ConsoleSplunkSettings
from tests.conftest import FAKE_PASSWORD

ORIGIN = "http://testserver"


class Neighbours(httpx2.AsyncBaseTransport):
    """Splunk et la passerelle sont simulés. OPA, sur 127.0.0.1, est le vrai."""

    def __init__(self) -> None:
        self.splunk_is_up = True
        self.gateway: dict[str, bool] | None = {"tools": True, "policy": True, "database": True}
        # Réponse à toute recherche qui contient la clé.
        self.answers: dict[str, list[dict[str, Any]]] = {}
        self.searches: list[dict[str, str]] = []
        # Exécutions que Splunk garde en mémoire : règles et autres recherches.
        self.runs: list[dict[str, Any]] = []
        self._real = httpx2.AsyncHTTPTransport()

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        host = request.url.host
        if host == "127.0.0.1":
            return await self._real.handle_async_request(request)
        if host == "gateway" and self.gateway is not None:
            ready = all(self.gateway.values())
            return httpx2.Response(200 if ready else 503, json=self.gateway)
        if host == "splunk" and self.splunk_is_up:
            return self._splunk(request)
        raise httpx2.ConnectError("éteint", request=request)

    async def aclose(self) -> None:
        await self._real.aclose()

    def _splunk(self, request: httpx2.Request) -> httpx2.Response:
        path = request.url.path
        if path == "/services/collector/health":
            assert "authorization" not in request.headers
            return httpx2.Response(200, json={"code": 17})
        assert request.headers["authorization"].startswith("Basic ")
        if path == "/services/server/info":
            return httpx2.Response(200, json={"entry": [{"content": {"version": "10.6.2"}}]})
        if path.endswith("/saved/searches"):
            content = {"cron_schedule": "* * * * *", "disabled": False, "is_scheduled": True}
            names = ("MCP-002 Unauthorized Tool Execution", "Licence Splunk à 70 %")
            entries = [{"name": name, "content": content} for name in names]
            return httpx2.Response(200, json={"entry": entries})
        if path.endswith("/search/jobs") and request.method == "GET":
            return httpx2.Response(200, json={"entry": self.runs})
        form = {name: values[0] for name, values in parse_qs(request.content.decode()).items()}
        self.searches.append(form)
        rows = next((rows for key, rows in self.answers.items() if key in form["search"]), [])
        return httpx2.Response(200, json={"results": rows, "messages": []})


def splunk_event(total: int = 1, **fields: Any) -> dict[str, str]:
    """Un événement tel que la recherche de l'explorateur le rend."""
    return {"total": str(total), "dans": "mcp_gateway", "brut": json.dumps(fields)}


def console(
    settings: Settings, neighbours: httpx2.AsyncBaseTransport | None = None, **overrides: Any
) -> FastAPI:
    return create_app(
        ConsoleSettings.model_validate(settings.model_dump() | overrides),
        ConsoleSplunkSettings.model_validate({"console_password": FAKE_PASSWORD}),
        neighbours or Neighbours(),
    )


class Browser:
    """Un navigateur ouvert sur la console : il garde le cookie et annonce son origine."""

    def __init__(self, app: FastAPI) -> None:
        self.http = httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app), base_url=ORIGIN, headers={"Origin": ORIGIN}
        )

    async def sign_in(self, name: str, password: str) -> httpx2.Response:
        return await self.http.post("/api/session", json={"name": name, "password": password})

    async def get(self, path: str, **query: Any) -> httpx2.Response:
        return await self.http.get(path, params=query)

    async def post(self, path: str, **body: Any) -> httpx2.Response:
        return await self.http.post(path, json=body)


type OpenBrowser = Callable[[], Browser]
