"""Accès au vrai Splunk depuis WSL, sans publier ses ports ni affaiblir la vérification TLS."""

import json
import os
import re
import ssl
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx2

APP = "/servicesNS/nobody/mcp_sentinel"
# Les macros qui choisissent les événements. Chaque règle commence par l'une d'elles.
SOURCE = re.compile(r'`(mcp_(?:calls|activity|detections|events))(?:\("([^"]*)"\))?`')


def _redirect(request: httpx2.Request) -> None:
    """Joint le conteneur par son adresse, en exigeant toujours le certificat de « splunk »."""
    request.url = request.url.copy_with(host=os.environ["TEST_SPLUNK_ADDRESS"])
    request.extensions = {**request.extensions, "sni_hostname": "splunk"}


class _Asynchronous(httpx2.AsyncHTTPTransport):
    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        _redirect(request)
        return await super().handle_async_request(request)


class ToContainer(httpx2.HTTPTransport):
    def __init__(self, verify: ssl.SSLContext) -> None:
        super().__init__(verify=verify)
        self.asynchronous = _Asynchronous(verify=verify)

    def handle_request(self, request: httpx2.Request) -> httpx2.Response:
        _redirect(request)
        return super().handle_request(request)


@contextmanager
def administrator(secrets: Path, context: ssl.SSLContext) -> Iterator["Splunk"]:
    """Splunk vu par son compte d'administration, réservé aux essais."""
    with httpx2.Client(
        base_url="https://splunk:8089",
        auth=("admin", (secrets / "splunk_admin_password").read_text().strip()),
        timeout=60,
        transport=ToContainer(verify=context),
    ) as client:
        yield Splunk(client)


class Splunk:
    def __init__(self, client: httpx2.Client) -> None:
        self.client = client
        self.macros: dict[str, str] = {
            name: entry["definition"] for name, entry in self._entries("admin/macros")
        }
        saved = [item for item in self._entries("saved/searches") if item[0].startswith("MCP-")]
        self.rules = {name[:7]: entry for name, entry in saved}
        self.names = {name[:7]: name for name, _ in saved}

    def _entries(self, path: str) -> list[tuple[str, dict[str, Any]]]:
        answer = self.client.get(f"{APP}/{path}", params={"output_mode": "json", "count": 0})
        answer.raise_for_status()
        return [(entry["name"], entry["content"]) for entry in answer.json()["entry"]]

    def search(self, spl: str, **window: str) -> list[dict[str, Any]]:
        answer = self.client.post(
            f"{APP}/search/jobs/export",
            data={
                "search": spl if spl.startswith("|") else f"search {spl}",
                "output_mode": "json",
                "preview": "false",
                "earliest_time": "-90d",
                "latest_time": "+1d",
            }
            | window,
        )
        assert answer.status_code == 200, answer.text[:500]
        lines = [json.loads(line) for line in answer.text.splitlines() if line]
        problems = [
            message["text"]
            for line in lines
            for message in line.get("messages", [])
            if message["type"] in {"ERROR", "FATAL", "WARN"}
        ]
        assert not problems, problems
        return [line["result"] for line in lines if "result" in line]

    def trigger(self, rule: str, **window: str) -> None:
        """Lance la règle comme le planificateur : mêmes alertes, mêmes actions, même filtrage."""
        name = self.names[rule]
        started = self.client.post(
            f"{APP}/saved/searches/{quote(name)}/dispatch",
            data={"trigger_actions": "1", "output_mode": "json", "dispatch.index_latest": "now"}
            | {f"dispatch.{key}": value for key, value in window.items()},
        )
        started.raise_for_status()
        job = f"{APP}/search/v2/jobs/{started.json()['sid']}"
        for _ in range(60):
            answer = self.client.get(job, params={"output_mode": "json"}).json()
            if answer["entry"][0]["content"]["isDone"]:
                return
            time.sleep(0.5)
        raise AssertionError(f"{name} ne se termine pas")

    def run_rule(self, rule: str, environment: str, **window: str) -> list[dict[str, Any]]:
        """Exécute la règle déployée, telle quelle, sur les événements d'un seul essai."""

        def scoped(found: re.Match[str]) -> str:
            name, argument = found.groups()
            definition = self.macros[f"{name}(1)" if argument else name]
            assert "`mcp_scope`" in definition
            definition = definition.replace("`mcp_scope`", f'environment="{environment}"')
            return definition.replace("$filter$", argument or "")

        saved = self.rules[rule]
        spl, replaced = SOURCE.subn(scoped, saved["search"])
        assert replaced == 1, f"{rule} doit commencer par une seule source"
        # « now » écarterait les événements indexés dans la seconde en cours.
        usual = {"index_earliest": saved["dispatch.index_earliest"], "index_latest": "+1m"}
        return self.search(spl, **usual | window)
