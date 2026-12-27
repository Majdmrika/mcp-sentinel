"""Envoi vers Splunk : forme des événements, tri des erreurs, TLS, configuration livrée."""

import json
import re
import ssl
import subprocess
import threading
from collections.abc import Iterator
from configparser import ConfigParser
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import httpx2
import pytest
from pydantic import ValidationError

from backend.core.verdicts import Decision
from backend.gateway.events import EventType, SecurityEvent
from backend.gateway.service import VIOLATIONS
from backend.integrations.splunk.client import (
    ConfigurationError,
    HecError,
    RejectedError,
    SplunkHECClient,
    TemporaryError,
)
from backend.integrations.splunk.config import SplunkSettings
from backend.integrations.splunk.events import INDEXES, to_hec
from backend.services.heartbeat import BEAT_SECONDS
from tests.event_fields import documented_fields
from tests.fake_splunk import TOKEN, FakeSplunk

ROOT = Path(__file__).parents[2]
APPS = ROOT / "splunk" / "apps"


def settings(**changes: Any) -> SplunkSettings:
    return SplunkSettings.model_validate({"hec_token": TOKEN} | changes)


def conf(app: str, name: str) -> ConfigParser:
    parser = ConfigParser(delimiters=("=",), interpolation=None, default_section="aucune")
    text = (APPS / app / "default" / name).read_text(encoding="utf-8")
    # Une recherche tient sur plusieurs lignes, reliées par une barre oblique inverse.
    parser.read_string(text.replace("\\\n", " "))
    return parser


def envelopes(**fields: Any) -> list[dict[str, Any]]:
    event = SecurityEvent.model_validate({"environment": "test"} | fields)
    payload = event.model_dump(mode="json", exclude_none=True)
    body = to_hec(payload, security_index="mcp_security", source="essai")
    return [json.loads(line) for line in body.splitlines()]


# --- Forme des événements ---


@pytest.mark.parametrize(
    ("fields", "index", "sourcetype"),
    [
        ({"event_type": "mcp_tool_decision", "decision": "allow"}, "mcp_gateway", "mcp:agent"),
        ({"event_type": "mcp_tool_execution"}, "mcp_gateway", "mcp:agent"),
        (
            {"event_type": "mcp_tool_execution", "severity": "medium"},
            "mcp_security",
            "mcp:agent",
        ),
        (
            {"event_type": "mcp_tool_decision", "decision": "deny", "severity": "low"},
            "mcp_security",
            "mcp:agent",
        ),
        (
            {"event_type": "mcp_authentication_failed", "severity": "medium"},
            "mcp_security",
            "mcp:gateway",
        ),
        (
            {"event_type": "mcp_policy_changed", "severity": "critical"},
            "mcp_security",
            "mcp:policy",
        ),
        ({"event_type": "mcp_policy_approved", "severity": "medium"}, "mcp_audit", "mcp:policy"),
        ({"event_type": "mcp_token_issued"}, "mcp_audit", "mcp:policy"),
        ({"event_type": "mcp_alert_received"}, "mcp_incidents", "mcp:incident"),
        ({"event_type": "mcp_alert_enriched"}, "mcp_threat_intel", "mcp:threat"),
    ],
)
def test_each_event_goes_to_one_index(fields: dict[str, Any], index: str, sourcetype: str) -> None:
    (sent,) = envelopes(**fields)
    assert (sent["index"], sent["sourcetype"]) == (index, sourcetype)


@pytest.mark.parametrize("event_type", list(EventType))
@pytest.mark.parametrize("severity", ["informational", "critical"])
def test_every_event_type_has_a_declared_destination(event_type: EventType, severity: str) -> None:
    (sent,) = envelopes(event_type=event_type, severity=severity)
    assert sent["index"] in INDEXES
    assert conf("mcp_sentinel", "props.conf").has_section(sent["sourcetype"])


def test_time_is_the_event_time_and_content_is_unchanged() -> None:
    moment = datetime(2026, 12, 24, 13, 5, 7, 123456, tzinfo=UTC)
    event = SecurityEvent(environment="test", event_type=EventType.TOOLS_LISTED, timestamp=moment)
    payload = event.model_dump(mode="json", exclude_none=True)
    sent = json.loads(to_hec(payload, security_index="mcp_security", source="essai"))
    assert sent["time"] == moment.timestamp()
    assert (sent["source"], sent["event"]) == ("essai", payload)


def test_each_finding_becomes_one_event_linked_to_its_call() -> None:
    finding = {"rule": "PI-01", "title": "x", "points": 60, "confidence": 1.0, "evidence": {}}
    fields = {
        "event_type": "mcp_tool_execution",
        "agent_id": "agent-rh",
        "decision": Decision.ALLOW,
        "severity": "medium",
        "detections": [finding, finding | {"rule": "SD-01", "points": 95}],
    }
    event = SecurityEvent.model_validate({"environment": "test"} | fields)
    payload = event.model_dump(mode="json", exclude_none=True)
    first, second = (
        [json.loads(line) for line in to_hec(payload, security_index="i", source="s").splitlines()]
        for _ in range(2)
    )
    # Renvoyés, les constats gardent leur identifiant : Splunk peut écarter les doublons.
    assert first == second
    call, injection, secret = first
    assert injection["index"] == secret["index"] == "mcp_detection"
    assert injection["event"]["parent_event_id"] == call["event"]["event_id"]
    assert injection["event"]["attack_type"] == "indirect_prompt_injection"
    assert injection["event"]["atlas_techniques"] == ["AML.T0080", "AML.T0099"]
    assert (injection["event"]["severity"], secret["event"]["severity"]) == ("medium", "critical")
    assert injection["event"]["agent_id"] == "agent-rh"
    assert len({item["event"]["event_id"] for item in first}) == 3
    # Chaque champ envoyé est décrit, et rien d'autre ne l'est.
    assert documented_fields() == set(SecurityEvent.model_fields) | set(injection["event"])


# --- Tri des erreurs ---


@pytest.mark.parametrize(
    ("status", "code", "expected"),
    [
        (503, 9, TemporaryError),
        (503, 23, TemporaryError),
        (500, 8, TemporaryError),
        (429, 26, TemporaryError),
        (403, 4, ConfigurationError),
        (401, 3, ConfigurationError),
        # Index absent ou interdit au jeton : c'est la configuration qu'il faut corriger.
        (400, 7, ConfigurationError),
        (400, 14, ConfigurationError),
        (404, 0, ConfigurationError),
        # Code inconnu : dans le doute, l'événement est conservé.
        (400, 99, ConfigurationError),
        (400, 6, RejectedError),
        (400, 12, RejectedError),
        (413, 0, RejectedError),
    ],
)
async def test_errors_are_sorted_by_what_to_do_next(
    status: int, code: int, expected: type[HecError]
) -> None:
    splunk = FakeSplunk()
    splunk.failure = (status, code)
    async with SplunkHECClient(settings(), splunk.transport) as client:
        with pytest.raises(expected) as raised:
            await client.send(b"{}")
    assert type(raised.value) is expected
    assert TOKEN not in str(raised.value)
    assert "panne simulée" not in str(raised.value)


@pytest.mark.parametrize("error", [httpx2.ConnectError("x"), httpx2.ReadTimeout("x")])
async def test_network_failure_is_temporary(error: httpx2.TransportError) -> None:
    splunk = FakeSplunk()
    splunk.failure = error
    async with SplunkHECClient(settings(), splunk.transport) as client:
        with pytest.raises(TemporaryError):
            await client.send(b"{}")


async def test_a_receipt_without_acknowledgment_is_not_enough() -> None:
    transport = httpx2.MockTransport(lambda _: httpx2.Response(200, json={"code": 0}))
    async with SplunkHECClient(settings(), transport) as client:
        with pytest.raises(ConfigurationError, match="useACK"):
            await client.send(b"{}")


async def test_acknowledgment_of_a_lost_batch_is_never_confused_with_another() -> None:
    """Après un redémarrage, Splunk recommence sa numérotation à zéro."""
    splunk = FakeSplunk()
    async with SplunkHECClient(settings(), splunk.transport) as client:
        lost = await client.send(b'{"event": "perdu"}')
        splunk.restart()
        kept = await client.send(b'{"event": "garde"}')
        assert lost[1] == kept[1] == 0
        assert await client.is_indexed(*kept)
        assert not await client.is_indexed(*lost)


# --- Réglages et TLS ---


@pytest.mark.parametrize(
    "change",
    [
        {"hec_url": "http://splunk:8088"},
        {"verify_tls": "false"},
        {"hec_token": "court"},
        {"index": "main"},
    ],
)
def test_unsafe_settings_are_refused(change: dict[str, str]) -> None:
    with pytest.raises(ValidationError) as raised:
        settings(**change)
    assert "court" not in str(raised.value)


def test_settings_come_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SPLUNK_HEC_URL", "https://autre:9999")
    monkeypatch.setenv("SPLUNK_VERIFY_TLS", "true")
    monkeypatch.setenv("SPLUNK_INDEX", "mcp_essai")
    monkeypatch.setenv("SPLUNK_HEC_TOKEN", TOKEN)
    loaded = SplunkSettings()
    assert str(loaded.hec_url) == "https://autre:9999/"
    assert loaded.index == "mcp_essai"
    assert TOKEN not in repr(loaded)


def certificate(folder: Path) -> Path:
    script = ROOT / "scripts" / "create-splunk-certificate.sh"
    subprocess.run(["bash", script, folder], check=True, capture_output=True)  # noqa: S603, S607
    return folder


@pytest.fixture(scope="module")
def tls_server(tmp_path_factory: pytest.TempPathFactory) -> Iterator[tuple[int, Path]]:
    folder = certificate(tmp_path_factory.mktemp("splunk"))

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            self.rfile.read(int(self.headers["Content-Length"]))
            body = b'{"text":"Success","code":0,"ackId":7}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_: object) -> None: ...

    server = HTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(folder / "splunk_server")
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server.server_port, folder
    server.shutdown()
    thread.join()
    server.server_close()


async def test_only_the_certificate_of_this_installation_is_accepted(
    tls_server: tuple[int, Path], tmp_path: Path
) -> None:
    port, folder = tls_server
    url = f"https://localhost:{port}"
    async with SplunkHECClient(settings(hec_url=url, ca_file=folder / "splunk_ca")) as client:
        assert (await client.send(b"{}"))[1] == 7
    # Même nom, mais signé par une autre autorité : un imposteur n'obtient pas les événements.
    other = certificate(tmp_path) / "splunk_ca"
    async with SplunkHECClient(settings(hec_url=url, ca_file=other)) as client:
        with pytest.raises(ConfigurationError, match="certificat"):
            await client.send(b"{}")


# --- Configuration livrée à Splunk ---


def declared_indexes() -> set[str]:
    return set(conf("mcp_sentinel", "indexes.conf").sections()) - {"default"}


def test_token_reaches_only_the_project_indexes() -> None:
    token = conf("mcp_sentinel_server", "inputs.conf")["http://mcp_sentinel"]
    assert len(declared_indexes()) == 6
    assert set(token["indexes"].split(",")) == declared_indexes()
    assert set(INDEXES) == declared_indexes()
    assert token["useACK"] == "true"
    assert "token" not in token


def test_disk_use_is_bounded() -> None:
    indexes = conf("mcp_sentinel", "indexes.conf")
    default = indexes["default"]["maxTotalDataSizeMB"]
    sizes = [int(indexes[name].get("maxTotalDataSizeMB", default)) for name in declared_indexes()]
    assert sum(sizes) == 5000


def test_nothing_is_sent_to_the_vendor() -> None:
    telemetry = conf("mcp_sentinel_server", "telemetry.conf")["general"]
    assert {value for key, value in telemetry.items() if key.startswith("send")} == {"false"}
    assert conf("mcp_sentinel_server", "web.conf")["settings"]["updateCheckerBaseURL"] == "0"


def test_dashboards_name_every_event_type_in_plain_words() -> None:
    labels = conf("mcp_sentinel", "macros.conf")["mcp_decision_label"]["definition"]
    # Une décision se lit d'après son verdict.
    named = set(EventType) - {EventType.TOOL_DECISION}
    assert [str(kind) for kind in named if f'event_type="{kind}"' not in labels] == []


def test_violations_are_the_same_for_the_gateway_and_for_splunk() -> None:
    definition = conf("mcp_sentinel", "macros.conf")["mcp_violation"]["definition"]
    assert set(re.findall(r'"([a-z_]+)"', definition)) == {str(reason) for reason in VIOLATIONS}


def test_silence_is_noticed_after_three_missing_beats() -> None:
    search = conf("mcp_sentinel", "savedsearches.conf")["MCP-019 Silent Component"]["search"]
    assert set(re.findall(r"now\(\)-(\d+)", search)) == {str(3 * BEAT_SECONDS)}
