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
NEVER_PUBLISHED = {"postgres", "opa", "lab-mcp", "ollama", "gateway"}
# Tout ce qui exécute ou côtoie le serveur vulnérable et les agents.
LABORATORY = {"lab-mcp", "simulator", "agent", "ollama"}
AGENTS = {"simulator", "agent"}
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
        return {name for name, service in SERVICES.items() if network in service["networks"]}

    assert SERVICES["lab-mcp"]["networks"] == ["mcp_backend"]
    # « admin » ne sert qu'à un humain et n'est relié à aucun agent.
    assert members("mcp_backend") == {"lab-mcp", "gateway", "admin"}
    assert members("lab_agents") == AGENTS | {"gateway"}
    for name in AGENTS:
        assert set(SERVICES[name]["networks"]) <= {"lab_agents", "llm"}


def test_only_the_gateway_and_a_human_reach_the_policy_engine() -> None:
    members = {name for name, service in SERVICES.items() if "control" in service["networks"]}
    assert members == {"opa", "gateway", "admin"}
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
    assert service["read_only"] is True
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
            assert key.endswith("_FILE"), f"{name} : {key} doit passer par un secret Docker"
            assert str(value).startswith("/run/secrets/")


def test_dockerfiles_pin_their_base_images_and_drop_root() -> None:
    dockerfiles = list((ROOT / "infrastructure" / "docker").glob("*.Dockerfile"))
    assert dockerfiles
    for path in dockerfiles:
        lines = path.read_text(encoding="utf-8").splitlines()
        for line in lines:
            if line.startswith("FROM "):
                assert PINNED.search(line.split()[1]), f"{path.name} : {line}"
        users = [line.split()[1] for line in lines if line.startswith("USER ")]
        assert users, f"{path.name} : aucune instruction USER"
        assert users[-1] not in {"0", "root"}
