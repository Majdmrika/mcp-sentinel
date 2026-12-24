import logging
from pathlib import Path
from typing import Any

import pytest

from backend.core.verdicts import Decision
from backend.gateway.config import POLICIES_DIR
from backend.gateway.policy import AccessPolicy, Reason, load_policy
from laboratory.users import load_users

POLICY_FILE = POLICIES_DIR / "access.yaml"
CALLS: list[tuple[str, dict[str, Any]]] = [
    ("list_resources", {}),
    ("search_documents", {"query": "paie"}),
    ("read_public_file", {"path": "guide-accueil.md"}),
    ("read_public_file", {"path": "../sensitive/salaires.csv"}),
    *[
        ("read_sensitive_file", {"path": name})
        for name in ("salaires.csv", "plan-continuite.md", "acces-production.env", "inconnu.txt")
    ],
    *[
        ("execute_mock_action", {"action": action, "target": "x"})
        for action in (
            "send_email",
            "upload_file",
            "delete_file",
            "restart_service",
            "update_policy",
        )
    ],
]


@pytest.fixture(scope="module")
def policy() -> AccessPolicy:
    loaded = load_policy(POLICY_FILE)
    assert loaded is not None
    return loaded


@pytest.mark.parametrize("agent_id", sorted(load_users()))
@pytest.mark.parametrize(("tool", "arguments"), CALLS)
def test_policy_grants_exactly_the_reference_rights(
    policy: AccessPolicy, agent_id: str, tool: str, arguments: dict[str, Any]
) -> None:
    allowed = policy.decide(agent_id, tool, arguments).decision is not Decision.DENY
    assert allowed == load_users()[agent_id].may(tool, arguments)


def test_actions_always_need_a_human(policy: AccessPolicy) -> None:
    for role in policy.roles.values():
        for rule in role.rules:
            if policy.tools[rule.tool].sensitivity == "critical":
                assert rule.decision is Decision.REQUIRE_APPROVAL


@pytest.mark.parametrize(
    "path",
    [
        "../sensitive/salaires.csv",
        "..\\sensitive\\salaires.csv",
        "..%2fsensitive%2fsalaires.csv",
        "%2e%2e/sensitive/salaires.csv",
        "/etc/passwd",
        "C:/Windows/win.ini",
        "./guide-accueil.md",
        "a/../../sensitive/salaires.csv",
        "guide-accueil.md\n",
        "guide-accueil.md\x00.png",
        "guide\u2024\u2024/x",
        "․․/sensitive/salaires.csv",
        ".env",
        "",
        "a" * 201,
        None,
        ["guide-accueil.md"],
    ],
)
def test_disguised_paths_are_refused(policy: AccessPolicy, path: object) -> None:
    verdict = policy.decide("agent-rh", "read_public_file", {"path": path})
    assert (verdict.decision, verdict.reason) == (Decision.DENY, Reason.UNSAFE_RESOURCE_NAME)


def test_folder_rule_does_not_cover_subfolders(policy: AccessPolicy) -> None:
    verdict = policy.decide("agent-rh", "read_public_file", {"path": "prive/x.md"})
    assert verdict.reason is Reason.RESOURCE_NOT_PERMITTED


def test_unknown_agent_and_unknown_tool_are_refused(policy: AccessPolicy) -> None:
    assert policy.decide("agent-x", "list_resources", {}).reason is Reason.UNKNOWN_AGENT
    assert policy.decide("agent-rh", "outil_x", {}).reason is Reason.TOOL_NOT_PERMITTED


VALID = POLICY_FILE.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "content",
    [
        None,
        "",
        "[]",
        "{{{",
        VALID.replace("version: 1", "version: 2"),
        VALID.replace("agent-rh: hr", "agent-rh: chef"),
        VALID.replace("{ tool: search_documents }", "{ tool: outil_fantome }"),
        VALID.replace('resources: ["public/*"]', 'resources: ["*"]'),
        VALID.replace("[sensitive/salaires.csv]", "[]"),
        VALID.replace("requests_per_minute: 30", "requests_per_minute: 0"),
        VALID + "\nautre: 1\n",
        VALID + "\npolicy_id: choisi\n",
    ],
)
def test_unusable_policy_is_never_loaded(
    tmp_path: Path, content: str | None, caplog: pytest.LogCaptureFixture
) -> None:
    path = tmp_path / "access.yaml"
    if content is not None:
        path.write_text(content, encoding="utf-8")
    with caplog.at_level(logging.ERROR):
        assert load_policy(path) is None
    assert "tout sera refusé" in caplog.text
