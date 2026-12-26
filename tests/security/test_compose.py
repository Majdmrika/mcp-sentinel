"""Règles d'isolation que docker-compose.yml doit respecter à chaque phase."""

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).parents[2]
COMPOSE: dict[str, Any] = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
SERVICES: dict[str, dict[str, Any]] = COMPOSE["services"]

# Services qui ne doivent jamais être joignables depuis la machine hôte (ARCHITECTURE.md §8).
NEVER_PUBLISHED = {"postgres", "opa", "lab-mcp", "ollama", "gateway", "shipper", "alerts"}
# Tout ce qui exécute ou côtoie le serveur vulnérable et les agents.
LABORATORY = {"lab-mcp", "simulator", "agent", "ollama"}
AGENTS = {"simulator", "agent"}
# L'image officielle prépare sa configuration sur son propre disque à chaque démarrage.
WRITABLE = {"splunk"}
PINNED = re.compile(r"@sha256:[0-9a-f]{64}$")

each_service = pytest.mark.parametrize("name", sorted(SERVICES))


@each_service
def test_ports_are_published_on_localhost_only(name: str) -> None:
    for port in SERVICES[name].get("ports", []):
        assert isinstance(port, str)
        assert port.startswith("127.0.0.1:"), f"{name} publie {port}"


@each_service
def test_internal_services_publish_nothing(name: str) -> None:
    if name in NEVER_PUBLISHED:
        assert "ports" not in SERVICES[name]
        for network in SERVICES[name]["networks"]:
            assert COMPOSE["networks"][network]["internal"] is True


@pytest.mark.parametrize("name", sorted(LABORATORY))
def test_laboratory_has_no_way_out(name: str) -> None:
    service = SERVICES[name]
    assert "ports" not in service
    assert "secrets" not in service
    assert "network_mode" not in service
    for network in service["networks"]:
        assert COMPOSE["networks"][network]["internal"] is True, f"{name} : {network} a une sortie"
        assert network != "data", f"{name} ne doit pas voir la base de données"


def test_gateway_is_the_only_passage_to_the_mcp_server() -> None:
    def members(network: str) -> set[str]:
        return {
            name for name, service in SERVICES.items() if network in service.get("networks", [])
        }

    assert SERVICES["lab-mcp"]["networks"] == ["mcp_backend"]
    # « admin » ne sert qu'à un humain et n'est relié à aucun agent.
    assert members("mcp_backend") == {"lab-mcp", "gateway", "admin"}
    assert members("lab_agents") == AGENTS | {"gateway"}
    for name in AGENTS:
        assert set(SERVICES[name]["networks"]) <= {"lab_agents", "llm"}


def test_only_the_gateway_and_humans_reach_the_policy_engine() -> None:
    members = {
        name for name, service in SERVICES.items() if "control" in service.get("networks", [])
    }
    # « backend » montre les règles à un humain et transmet son accord.
    assert members == {"opa", "gateway", "admin", "backend"}
    assert SERVICES["opa"]["networks"] == ["control"]


def test_policy_engine_cannot_be_changed_while_it_runs() -> None:
    service = SERVICES["opa"]
    assert "--authorization=basic" in service["command"]
    assert service["volumes"] == ["${OPA_RULES_DIR:-./policies/rego}:/policies:ro"]
    # Aucun secret : OPA n'a rien à voler.
    assert "secrets" not in service


def test_gateway_does_not_hold_the_owner_password() -> None:
    assert [secret["source"] for secret in SERVICES["gateway"]["secrets"]] == [
        "sentinel_gateway_password"
    ]


@each_service
def test_containers_are_hardened(name: str) -> None:
    service = SERVICES[name]
    assert service["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in service["security_opt"]
    assert service["read_only"] is (name not in WRITABLE)
    assert service.get("privileged", False) is False
    assert service["init"] is True
    assert "mem_limit" in service
    assert not [v for v in service.get("volumes", []) if "docker.sock" in str(v)]


@each_service
def test_images_are_pinned_or_built_here(name: str) -> None:
    service = SERVICES[name]
    assert "build" in service or PINNED.search(service["image"])


@each_service
def test_no_password_in_environment(name: str) -> None:
    for key, value in SERVICES[name].get("environment", {}).items():
        if re.search(r"PASSWORD|TOKEN|SECRET|KEY", key):
            # Un chemin de fichier, jamais la valeur.
            assert str(value).startswith("/run/secrets/"), f"{name} : {key}"


def test_splunk_can_be_visited_but_cannot_reach_the_internet() -> None:
    service = SERVICES["splunk"]
    assert service["user"] == "splunk"
    # HEC et REST ne servent qu'aux autres conteneurs.
    assert service["ports"] == ["127.0.0.1:8000:8000"]
    assert set(service["networks"]) == {"siem", "console"}
    assert COMPOSE["networks"]["siem"]["internal"] is True
    assert service["dns"] == ["127.0.0.1"]
    options = COMPOSE["networks"]["console"]["driver_opts"]
    assert options["com.docker.network.bridge.enable_ip_masquerade"] == "false"


def test_the_console_can_be_visited_but_cannot_reach_the_internet() -> None:
    service = SERVICES["backend"]
    assert service["ports"] == ["127.0.0.1:8200:8200"]
    # Tous ses réseaux sont internes, sauf celui d'où vient le navigateur, sans sortie possible.
    outside = {
        name for name in service["networks"] if not COMPOSE["networks"][name].get("internal")
    }
    assert outside == {"console"}


def test_only_the_reader_accepts_the_splunk_contract() -> None:
    """Le dépôt ne doit jamais accepter un contrat à la place de la personne qui l'utilise."""
    environment = SERVICES["splunk"]["environment"]
    assert environment["SPLUNK_GENERAL_TERMS"] == "${SPLUNK_GENERAL_TERMS:-}"
    assert environment["SPLUNK_START_ARGS"] == "${SPLUNK_START_ARGS:-}"
    example = (ROOT / ".env.example").read_text(encoding="utf-8").splitlines()
    assert not [line for line in example if "accept" in line and not line.startswith("#")]


def test_detection_rules_cannot_be_changed_from_splunk() -> None:
    mounts = [str(v) for v in SERVICES["splunk"]["volumes"] if str(v).startswith("./")]
    assert len(mounts) == 6
    assert all(mount.endswith(":ro") for mount in mounts)


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("shipper", ["sentinel_shipper_password", "splunk_hec_token", "splunk_ca"]),
        ("alerts", ["sentinel_alerts_password", "splunk_reader_password", "splunk_ca"]),
        ("backend", ["sentinel_console_password", "splunk_console_password", "splunk_ca"]),
    ],
)
def test_services_hold_only_their_own_secrets(name: str, expected: list[str]) -> None:
    secrets = SERVICES[name]["secrets"]
    assert [item if isinstance(item, str) else item["source"] for item in secrets] == expected
