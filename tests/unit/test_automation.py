"""Scénarios automatiques : ce que leurs fichiers permettent, et quand ils se déclenchent."""

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from backend.services.automation import DIRECTORY, Propose, Workflow, load_workflows

NOW = datetime(2026, 12, 26, 12, 0, tzinfo=UTC)
SHIPPED = {workflow.name: workflow for workflow in load_workflows()[0]}


def incident(**changes: Any) -> Any:
    return {
        "subject": "agent:agent-rh",
        "severity": "high",
        "status": "new",
        "opened_at": NOW - timedelta(minutes=5),
        "rules": ["MCP-002"],
        "played": [],
    } | changes


def due(**changes: Any) -> set[str]:
    return {name for name, item in SHIPPED.items() if item.due(incident(**changes), NOW)}


def test_shipped_workflows_are_readable() -> None:
    workflows, unreadable = load_workflows()
    assert unreadable == []
    assert {workflow.name for workflow in workflows} == {
        path.stem for path in DIRECTORY.glob("*.yaml")
    }


def test_workflows_start_in_the_right_cases() -> None:
    assert due() == {"nouvel-incident"}
    assert due(rules=["MCP-002", "MCP-006"]) == {"nouvel-incident", "confiner-un-agent"}
    # Plusieurs agents ou aucun : on ne saurait pas lequel arrêter.
    assert due(rules=["MCP-007"], subject="server:documents") == {"nouvel-incident"}
    late = NOW - timedelta(minutes=31)
    assert due(opened_at=late, played=["nouvel-incident"]) == {"incident-oublie"}
    assert due(opened_at=late, played=["nouvel-incident"], status="in_progress") == set()
    assert due(opened_at=late, played=list(SHIPPED)) == set()


VALID = """version: 1
name: essai
description: Essai.
when: {subject: agent}
steps:
  - propose: revoke_tokens
    reason: Essai.
"""


def written(directory: Path, content: str) -> Path:
    path = directory / "essai.yaml"
    path.write_text(content, encoding="utf-8")
    return path


def test_minimum_severity_is_respected(tmp_path: Path) -> None:
    content = VALID.replace("{subject: agent}", "{subject: agent, minimum_severity: critical}")
    workflow = Workflow.load(written(tmp_path, content))
    assert isinstance(workflow.steps[0], Propose)
    assert not workflow.due(incident(), NOW)
    assert workflow.due(incident(severity="critical"), NOW)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("propose: revoke_tokens", "execute: revoke_tokens"),
        ("propose: revoke_tokens", "propose: delete_everything"),
        ("{subject: agent}", "{}"),
        ("name: essai", "name: autre"),
        ("version: 1", "version: 2"),
        ("description: Essai.", "description: ["),
        ("    reason: Essai.", "    reason: Essai.\n    approved: true"),
    ],
)
def test_unsafe_or_unreadable_workflow_is_refused(tmp_path: Path, old: str, new: str) -> None:
    written(tmp_path, VALID)
    assert load_workflows(tmp_path)[1] == []
    written(tmp_path, VALID.replace(old, new))
    assert load_workflows(tmp_path) == ([], ["essai"])
