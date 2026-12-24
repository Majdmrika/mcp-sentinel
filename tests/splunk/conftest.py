"""Tests dans le vrai Splunk : passer par scripts/test-splunk.sh.

Ils envoient de vrais événements par HEC, marqués ``environment=test-…`` : les règles, les alertes
et les tableaux de bord les ignorent. Ils n'effacent rien.
"""

import asyncio
import os
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path

import httpx2
import pytest

from backend.gateway.events import SecurityEvent
from backend.integrations.splunk.client import SplunkHECClient
from backend.integrations.splunk.config import SplunkSettings
from backend.integrations.splunk.events import to_hec
from tests.splunk.server import Splunk, ToContainer


@pytest.fixture(scope="session")
def secrets() -> Path:
    if "TEST_SPLUNK_ADDRESS" not in os.environ:
        pytest.exit("Splunk introuvable : lancer scripts/test-splunk.sh.", returncode=2)
    return Path(os.environ["SENTINEL_SECRETS_DIR"])


@pytest.fixture(scope="session")
def hec_settings(secrets: Path) -> SplunkSettings:
    return SplunkSettings.model_validate(
        {
            "hec_token": (secrets / "splunk_hec_token").read_text().strip(),
            "ca_file": secrets / "splunk_ca",
        }
    )


@pytest.fixture(scope="session")
def splunk(secrets: Path, hec_settings: SplunkSettings) -> Iterator[Splunk]:
    password = (secrets / "splunk_admin_password").read_text().strip()
    with httpx2.Client(
        base_url="https://splunk:8089",
        auth=("admin", password),
        timeout=60,
        transport=ToContainer(verify=hec_settings.tls_context()),
    ) as client:
        yield Splunk(client)


@pytest.fixture(scope="session")
def send(hec_settings: SplunkSettings) -> Callable[..., None]:
    """Envoie des événements par HEC et attend que Splunk les ait écrits sur son disque."""

    async def deliver(body: bytes, times: int) -> None:
        transport = ToContainer(verify=hec_settings.tls_context()).asynchronous
        async with SplunkHECClient(hec_settings, transport) as client:
            for receipt in [await client.send(body) for _ in range(times)]:
                for _ in range(120):
                    if await client.is_indexed(*receipt):
                        break
                    await asyncio.sleep(0.5)
                else:
                    pytest.fail("Splunk n'a pas confirmé l'indexation en une minute.")

    def run(events: Iterable[SecurityEvent], times: int = 1) -> None:
        payloads = [event.model_dump(mode="json", exclude_none=True) for event in events]
        bodies = [to_hec(item, security_index="mcp_security", source="essai") for item in payloads]
        asyncio.run(deliver(b"\n".join(bodies), times))

    return run
