"""Outils communs. Un test ne dépend jamais des variables ``SENTINEL_*`` du poste."""

import asyncio
import os
import socket
import subprocess
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

import httpx2
import pytest
import uvicorn
from starlette.types import ASGIApp

from backend.core.config import Settings
from backend.policy_engine.opa import PolicyEngine, Rules

# Installé par scripts/install-opa.sh.
OPA_BINARY = Path.home() / ".venvs" / "opa" / "opa"
RULES_DIR = Path(__file__).parents[1] / "policies" / "rego"

FAKE_PASSWORD = "mot-de-passe-de-test-sans-valeur"  # noqa: S105 - valeur factice


@pytest.fixture
def clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in list(os.environ):
        if name.startswith("SENTINEL_"):
            monkeypatch.delenv(name)


@pytest.fixture
def make_settings(clean_env: None) -> Callable[..., Settings]:
    def build(**overrides: object) -> Settings:
        values: dict[str, object] = {
            "environment": "test",
            "database_host": "127.0.0.1",
            "database_password": FAKE_PASSWORD,
            "allowed_hosts": ("testserver",),
        }
        return Settings.model_validate(values | overrides)

    return build


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


@contextmanager
def serve(app: ASGIApp, port: int) -> Iterator[None]:
    running = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=running.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not running.started:
        assert time.monotonic() < deadline, "le serveur de test ne démarre pas"
        time.sleep(0.02)
    try:
        yield
    finally:
        running.should_exit = True
        thread.join(timeout=10)


@contextmanager
def run_opa(
    rules: Path = RULES_DIR, authorization: str = "basic", port: int | None = None
) -> Iterator[str]:
    """Vrai serveur OPA, dans la version épinglée, avec les options de docker-compose.yml."""
    if not OPA_BINARY.exists():
        pytest.fail("OPA introuvable : lancer scripts/setup-dev.sh.")
    url = f"http://127.0.0.1:{port or free_port()}"
    options = [f"--addr={url[7:]}", f"--authorization={authorization}", "--log-level=error"]
    server = subprocess.Popen(  # noqa: S603
        [OPA_BINARY, "run", "--server", *options, "--skip-version-check", "--bundle", str(rules)],
        stdin=subprocess.DEVNULL,
    )
    try:
        deadline = time.monotonic() + 10
        while True:
            try:
                httpx2.get(f"{url}/health", timeout=1, trust_env=False).raise_for_status()
                break
            except httpx2.TransportError:
                assert server.poll() is None, "OPA s'est arrêté"
                assert time.monotonic() < deadline, "OPA ne démarre pas"
                time.sleep(0.02)
        yield url
    finally:
        server.terminate()
        server.wait(timeout=10)


@pytest.fixture(scope="session")
def opa_url() -> Iterator[str]:
    with run_opa() as url:
        yield url


def read_rules(url: str) -> Rules:
    async def read() -> Rules:
        engine = PolicyEngine(url)
        try:
            return await engine.rules()
        finally:
            await engine.close()

    return asyncio.run(read())


@pytest.fixture(scope="session")
def rules(opa_url: str) -> Rules:
    """Règles du dépôt, telles qu'OPA les applique."""
    return read_rules(opa_url)
