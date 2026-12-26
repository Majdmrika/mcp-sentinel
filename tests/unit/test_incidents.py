"""Critères d'ouverture des incidents et fiches de réponse."""

import csv
from pathlib import Path

import pytest
from pydantic import ValidationError

from backend.services.incidents import Criteria, load_criteria

ROOT = Path(__file__).parents[2]
PLAYBOOKS = ROOT / "incident_response" / "playbooks"


def rules() -> dict[str, str]:
    path = ROOT / "splunk" / "apps" / "mcp_sentinel" / "lookups" / "mcp_rules.csv"
    with path.open(encoding="utf-8", newline="") as file:
        return {row["rule_id"]: row["severity"] for row in csv.DictReader(file)}


def test_every_rule_has_a_playbook_that_names_it() -> None:
    playbooks = Criteria.load().playbooks
    assert set(playbooks) == set(rules())
    for rule, name in playbooks.items():
        assert rule in (PLAYBOOKS / f"{name}.md").read_text(encoding="utf-8"), rule
    assert {path.stem for path in PLAYBOOKS.glob("*.md")} == set(playbooks.values())


def test_only_grave_alerts_open_an_incident() -> None:
    criteria = Criteria.load()
    opening = {rule for rule, severity in rules().items() if criteria.opens(rule, severity)}
    assert set(rules()) - opening == {"MCP-005", "MCP-008", "MCP-009", "MCP-012"}


@pytest.mark.parametrize(
    "content", [None, "", "version: 1\nminimum_severity: [", "version: 1\ninconnu: 1\n"]
)
def test_unreadable_criteria_fall_back_to_the_usual_ones(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, content: str | None
) -> None:
    path = tmp_path / "criteria.yaml"
    if content is not None:
        path.write_text(content, encoding="utf-8")
    fallback = load_criteria(path)
    assert "illisibles" in caplog.text
    shipped = Criteria.load()
    assert fallback == shipped.model_copy(update={"playbooks": {}})


def test_contradictory_criteria_are_refused() -> None:
    with pytest.raises(ValidationError, match="always"):
        Criteria(always=frozenset({"MCP-001"}), never=frozenset({"MCP-001"}))
