import socket
from collections.abc import Callable, Iterator

import pytest
from starlette.testclient import TestClient

from backend.core.config import Settings
from tests.conftest import FAKE_PASSWORD
from tests.console import console


@pytest.fixture
def closed_port() -> int:
    """Port local libre : personne n'y répond."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


@pytest.fixture
def client(make_settings: Callable[..., Settings], closed_port: int) -> Iterator[TestClient]:
    with TestClient(console(make_settings(database_port=closed_port))) as test_client:
        yield test_client


def test_live_does_not_need_the_database(client: TestClient) -> None:
    response = client.get("/api/health/live")
    assert response.status_code == 200
    assert response.json() == {"status": "alive"}


def test_ready_reports_an_unreachable_database_without_details(client: TestClient) -> None:
    response = client.get("/api/health/ready")
    assert response.status_code == 503
    assert response.json() == {
        "status": "not_ready",
        "database": "unreachable",
        "migrations": "unknown",
    }


def test_database_failure_is_logged_without_the_password(
    client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    client.get("/api/health/ready")
    assert "PostgreSQL ne répond pas" in caplog.text
    assert FAKE_PASSWORD not in caplog.text


def test_unexpected_host_header_is_refused(client: TestClient) -> None:
    response = client.get("/api/health/live", headers={"Host": "attaquant.example"})
    assert response.status_code == 400


@pytest.mark.parametrize(("environment", "expected"), [("production", 404), ("development", 200)])
def test_api_documentation_is_hidden_in_production(
    make_settings: Callable[..., Settings], environment: str, expected: int
) -> None:
    with TestClient(console(make_settings(environment=environment))) as test_client:
        assert test_client.get("/api/openapi.json").status_code == expected
        # Sa page chargerait des scripts d'un autre site : elle n'existe jamais.
        assert test_client.get("/api/docs").status_code == 404
