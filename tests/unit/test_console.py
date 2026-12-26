"""Console sans base de données : mots de passe, recherches SPL, protections du navigateur."""

import re
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import get_args
from uuid import uuid4

import httpx2
import pytest
from pydantic import ValidationError
from starlette.testclient import TestClient

from backend.core.config import Settings
from backend.core.verdicts import Decision, Operation, Reason, Sensitivity
from backend.gateway.events import EventType
from backend.integrations.splunk.config import ConsoleSplunkSettings
from backend.integrations.splunk.reader import SplunkUnavailableError
from backend.integrations.splunk.search import SplunkSearch
from backend.security_engine.findings import RULES
from backend.services import accounts, labels
from backend.services.accounts import Person, Role
from backend.services.activity import EventFilter
from tests.conftest import FAKE_PASSWORD, free_port
from tests.console import ORIGIN, Neighbours, console


def test_passwords_are_random_and_stored_only_as_a_slow_hash() -> None:
    first, second = accounts.new_password(), accounts.new_password()
    assert first != second
    assert len(first.replace("-", "")) == 20
    stored = accounts.hash_password(first)
    assert first not in stored
    assert stored != accounts.hash_password(first)
    assert accounts.matches(first, stored)
    assert not accounts.matches(second, stored)


def test_each_role_includes_the_one_below() -> None:
    allowed = {
        role: [other for other in Role if Person(uuid4(), "x", role).may(other)] for role in Role
    }
    assert allowed[Role.VIEWER] == [Role.VIEWER]
    assert allowed[Role.ANALYST] == [Role.VIEWER, Role.ANALYST]
    assert allowed[Role.ADMIN] == [Role.VIEWER, Role.ANALYST, Role.ADMIN]


# --- Recherches SPL ---


def test_filters_become_a_readable_search() -> None:
    wanted = EventFilter.model_validate(
        {"agent": "agent-rh", "decision": "deny", "text": "salaires.csv"}
    )
    assert wanted.spl() == (
        'index=mcp_* decision="deny" agent_id="agent-rh" "*salaires.csv*"'
        ' NOT event_type="mcp_heartbeat" `mcp_scope` | dedup event_id'
    )
    # Les battements restent consultables, à condition de les demander.
    beats = EventFilter.model_validate({"event_type": "mcp_heartbeat"}).spl()
    assert beats == 'index=mcp_* event_type="mcp_heartbeat" `mcp_scope` | dedup event_id'


@pytest.mark.parametrize("name", ["agent", "tool", "text"])
@pytest.mark.parametrize(
    "value",
    [
        'x" OR index=_internal "',
        "x | delete",
        "`mcp_calls`",
        "[search index=_internal]",
        "x\\",
        "*",
        "a\nb",
        "$token$",
        "",
        "x" * 121,
    ],
)
def test_a_filter_cannot_change_the_search(name: str, value: str) -> None:
    with pytest.raises(ValidationError):
        EventFilter.model_validate({name: value})


def _search(handler: Callable[[httpx2.Request], httpx2.Response]) -> SplunkSearch:
    settings = ConsoleSplunkSettings.model_validate({"console_password": FAKE_PASSWORD})
    return SplunkSearch(settings, httpx2.MockTransport(handler))


@pytest.mark.parametrize(
    ("answer", "message"),
    [
        (httpx2.Response(401, text=FAKE_PASSWORD), "HTTP 401"),
        (httpx2.Response(200, text="<html>"), "réponse illisible"),
        (
            httpx2.Response(
                200, json={"messages": [{"type": "FATAL", "text": "Unknown search command"}]}
            ),
            "Unknown search command",
        ),
    ],
)
async def test_failed_search_is_never_an_empty_result(
    answer: httpx2.Response, message: str
) -> None:
    async with _search(lambda _: answer) as splunk:
        with pytest.raises(SplunkUnavailableError, match=message) as error:
            await splunk.rows("index=mcp_*", "-24h")
    assert FAKE_PASSWORD not in str(error.value)


async def test_splunk_that_does_not_answer_is_reported() -> None:
    def down(request: httpx2.Request) -> httpx2.Response:
        raise httpx2.ConnectError("éteint", request=request)

    async with _search(down) as splunk:
        with pytest.raises(SplunkUnavailableError, match="ConnectError"):
            await splunk.version()
        assert await splunk.hec_healthy() is False


# --- Interface et navigateur ---

LABELS = Path(__file__).parents[2] / "frontend" / "src" / "services" / "labels.ts"


@pytest.mark.parametrize(
    ("table", "codes"),
    [
        ("EVENT_TYPES", {*EventType, "mcp_detection"}),
        ("DECISIONS", set(Decision)),
        ("REASONS", set(Reason)),
        ("SEVERITIES", set(labels.SEVERITIES)),
        ("STATUSES", set(labels.STATUSES)),
        ("VERDICTS", set(labels.VERDICTS)),
        ("ENTRY_ACTIONS", set(labels.ACTIONS)),
        ("RESPONSES", set(labels.RESPONSES)),
        ("ROLES", set(Role)),
        ("OPERATIONS", set(get_args(Operation))),
        ("SENSITIVITIES", set(get_args(Sensitivity))),
        ("ATTACKS", {rule.attack_type for rule in RULES.values()}),
    ],
)
def test_the_interface_has_a_word_for_every_code(table: str, codes: set[str]) -> None:
    """Un code ajouté au serveur sans mot français s'afficherait tel quel."""
    found = re.search(rf"export const {table}\b.*?= \{{(.*?)\n\}}", LABELS.read_text("utf-8"), re.S)
    assert found
    words = set(re.findall(r'^  "?(\w+)"?:', found[1], re.M))
    assert {str(code) for code in codes} - words == set()


@pytest.fixture
def interface(tmp_path: Path) -> Path:
    root = tmp_path / "interface"
    (root / "assets").mkdir(parents=True)
    (root / "index.html").write_text("<title>MCP Sentinel</title>", encoding="utf-8")
    (root / "assets" / "app-abc.js").write_text("1", encoding="utf-8")
    (tmp_path / "secret.txt").write_text("secret", encoding="utf-8")
    return root


@pytest.fixture
def client(make_settings: Callable[..., Settings], interface: Path) -> TestClient:
    settings = make_settings(database_port=free_port())
    return TestClient(console(settings, Neighbours(), interface_dir=interface))


def test_every_page_of_the_interface_is_the_same_file(client: TestClient) -> None:
    with client:
        for page in ("/", "/incidents/12", "/index.html"):
            answer = client.get(page)
            assert (answer.status_code, answer.text) == (200, "<title>MCP Sentinel</title>")
            assert answer.headers["cache-control"] == "no-cache"
        script = client.get("/assets/app-abc.js")
        assert "immutable" in script.headers["cache-control"]
        # Une adresse d'API inconnue n'est pas une page.
        assert client.get("/api/inconnue").status_code == 404


@pytest.mark.parametrize(
    "path", ["/../secret.txt", "/%2e%2e/secret.txt", "/assets/..%2f..%2fsecret.txt", "//secret.txt"]
)
def test_no_file_outside_the_interface_is_served(client: TestClient, path: str) -> None:
    with client:
        assert "secret" not in client.get(path).text


def test_browser_is_told_to_trust_nothing_else(client: TestClient) -> None:
    with client:
        page, api = client.get("/"), client.get("/api/health/live")
    for answer in (page, api):
        policy = answer.headers["content-security-policy"]
        assert "default-src 'none'" in policy
        assert "unsafe" not in policy
        assert "http" not in policy
        assert "frame-ancestors 'none'" in policy
        assert answer.headers["x-content-type-options"] == "nosniff"
        assert answer.headers["referrer-policy"] == "no-referrer"
    assert api.headers["cache-control"] == "no-store"


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"Origin": "null"},
        {"Origin": "http://attaquant.example"},
        # Une autre application du même PC est du même « site », mais pas de la même origine.
        {"Origin": "http://testserver:8000"},
        {"Origin": "https://testserver"},
    ],
)
def test_writing_from_another_page_is_refused(
    client: TestClient, headers: dict[str, str], caplog: pytest.LogCaptureFixture
) -> None:
    body = {"name": "x", "password": "y"}
    with client:
        answer = client.post("/api/session", json=body, headers=headers)
    assert answer.status_code == 403
    assert answer.json() == {"detail": "demande refusée : origine inattendue"}
    assert "content-security-policy" in answer.headers
    # Pas de base de données ici : le refus tient, et l'absence de trace est elle-même signalée.
    assert "Refus non journalisé (origine inattendue)" in caplog.text


def test_a_huge_request_is_refused_before_it_is_read(client: TestClient) -> None:
    with client:
        answer = client.post("/api/session", content=b"x" * 70_000, headers={"Origin": ORIGIN})
        # Une taille cachée est refusée aussi, une demande sans corps ne l'est pas.
        hidden = client.post("/api/session", content=iter([b"{}"]), headers={"Origin": ORIGIN})
        empty = client.delete("/api/session", headers={"Origin": ORIGIN})
    assert answer.status_code == hidden.status_code == 413
    assert empty.status_code == 204


def test_the_first_note_does_not_wait_for_the_detectors() -> None:
    """Les charger prend plusieurs secondes, pendant lesquelles la console ne répond à personne."""
    program = (
        "import sys\n"
        "from backend.core.config import Settings\n"
        "from tests.console import console\n"
        "console(Settings(database_password='mot-de-passe-de-test'))\n"
        "sys.exit('backend.security_engine.sensitive_data' not in sys.modules)\n"
    )
    # Un processus neuf : les autres tests ont déjà chargé les détecteurs dans celui-ci.
    done = subprocess.run([sys.executable, "-c", program], check=False, capture_output=True)  # noqa: S603
    assert done.returncode == 0, done.stderr.decode()
