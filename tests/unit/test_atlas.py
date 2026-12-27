"""Catalogue MITRE ATLAS : sa fabrication, sa conformité et le contexte qu'il donne."""

import csv
import hashlib
import json
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import httpx2
import pytest

from backend.integrations.atlas import build
from backend.integrations.atlas.catalogue import (
    FILE,
    TACTICS,
    Catalogue,
    Technique,
    load_catalogue,
)
from backend.security_engine.findings import RULES

SOURCE = json.loads(build.SOURCE.read_text(encoding="utf-8"))
RETRIEVED = date.fromisoformat(SOURCE["retrieved"])


@pytest.fixture(scope="module")
def catalogue() -> Catalogue:
    return Catalogue.load()


def test_every_technique_we_name_exists(catalogue: Catalogue) -> None:
    named = {technique for rule in RULES.values() for technique in rule.atlas}
    with (FILE.parent / "mcp_rules.csv").open(encoding="utf-8") as file:
        named |= {t for row in csv.DictReader(file) for t in row["atlas_techniques"].split()}
    assert len(named) > 10
    assert [technique for technique in sorted(named) if technique not in catalogue] == []


def test_context_names_its_source_and_dates(catalogue: Catalogue) -> None:
    context = catalogue.context("AML.T0053", RETRIEVED)
    assert (context.status, context.technique_name) == ("current", "AI Agent Tool Invocation")
    assert (context.source, context.source_version) == (SOURCE["name"], SOURCE["version"])
    assert context.retrieved == RETRIEVED
    assert context.expires == RETRIEVED + timedelta(days=90)
    assert context.url == "https://atlas.mitre.org/techniques/AML.T0053"


def test_old_catalogue_is_still_used_but_flagged(catalogue: Catalogue) -> None:
    last_day = RETRIEVED + timedelta(days=90)
    assert catalogue.context("AML.T0053", last_day).status == "current"
    late = catalogue.context("AML.T0053", last_day + timedelta(days=1))
    assert (late.status, late.technique_name) == ("expired", "AI Agent Tool Invocation")


def test_tactics_follow_the_published_matrix(catalogue: Catalogue) -> None:
    with FILE.open(encoding="utf-8", newline="") as file:
        named = {name for row in csv.DictReader(file) for name in row["tactics"].split("|")}
    # Une tactique ajoutée ou renommée par MITRE doit trouver sa place dans l'ordre.
    assert named == set(TACTICS)
    empty = catalogue.by_tactic([])
    assert [row["name"] for row in empty] == list(TACTICS)
    assert {row["alerts"] for row in empty} == {0}
    assert all(row["known"] for row in empty)


def test_an_unreadable_catalogue_gives_no_tactic() -> None:
    # Des zéros feraient croire qu'aucune alerte n'est liée à une tactique.
    assert Catalogue(None).by_tactic([(["AML.T0053"], 3)]) == []


def test_missing_knowledge_is_said_not_invented(catalogue: Catalogue) -> None:
    unknown = catalogue.context("AML.T9999", RETRIEVED)
    assert unknown.model_dump(exclude_none=True) == {
        "status": "unknown",
        "technique_id": "AML.T9999",
    }
    assert Catalogue(None).context("AML.T0053", RETRIEVED).status == "unavailable"


@pytest.mark.parametrize("damage", ["missing", "empty", "twice", "malformed"])
def test_damaged_catalogue_never_stops_the_alerts(
    damage: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    header, first, *_ = FILE.read_text(encoding="utf-8").splitlines(keepends=True)
    copy = tmp_path / "mcp_atlas.csv"
    content = {
        "empty": header,
        "twice": header + first + first,
        "malformed": header + first.replace("AML.T0000", "T0000"),
    }
    if damage in content:
        copy.write_text(content[damage], encoding="utf-8")
    with pytest.raises((OSError, ValueError)):
        Catalogue.load(copy)
    monkeypatch.setattr(Catalogue.load.__func__, "__defaults__", (copy,))  # type: ignore[attr-defined]
    assert load_catalogue().context("AML.T0053", RETRIEVED).status == "unavailable"


# --- Fabrication à partir de la publication officielle ---


def published(**changes: Any) -> dict[str, Any]:
    """Une publication ATLAS réduite à deux techniques."""

    def technique(name: str, **more: Any) -> dict[str, Any]:
        return {
            "name": name,
            "description": "Voir [l'autre](/techniques/AML.T0001) | ici.\n\nSuite omise.",
            "maturity": "Realized",
            "modified-date": "2026-10-01",
        } | more

    def link(source: str, target: str) -> dict[str, str]:
        return {"source": source, "target": target}

    return {
        "format-version": "6.2.0",
        "collection": {"name": "ATLAS", "version": "2026.11", "modified-date": "2026-11-27"},
        "tactics": {"AML.TA0005": {"name": "Execution"}},
        "techniques": {
            "AML.T0001": technique("Mère", **{"attack-reference": {"id": "T1078"}}),
            "AML.T0001.000": technique("Fille", description="Phrase. " * 80),
        },
        "mitigations": {"AML.M0001": {"id": "AML.M0001", "name": "Filtrer"}},
        "case-studies": {
            "AML.CS0001": {
                "id": "AML.CS0001",
                "name": "Vol",
                "type": "Incident",
                "start-date": "2025-03-01",
            },
            "AML.CS0002": {
                "id": "AML.CS0002",
                "name": "Essai",
                "type": "Exercise",
                "start-date": "2026-01-01",
            },
        },
        "relationships": {
            "AML.T0001": {"achieves": [link("AML.T0001", "AML.TA0005")]},
            "AML.M0001": {"mitigates": [link("AML.M0001", "AML.T0001")]},
            # Le même cas cite la technique et sa sous-technique : il ne compte qu'une fois.
            "AML.CS0001": {
                "employs": [link("AML.CS0001", "AML.T0001"), link("AML.CS0001", "AML.T0001.000")]
            },
            "AML.CS0002": {"employs": [link("AML.CS0002", "AML.T0001.000")]},
        },
    } | changes


def test_catalogue_links_cases_mitigations_and_tactics() -> None:
    parent, child = build.build(published(), RETRIEVED)
    assert (parent.technique_name, child.technique_name) == ("Mère", "Mère: Fille")
    assert parent.summary == "Voir l'autre / ici."
    assert (parent.case_count, parent.incident_count, parent.attack_id) == (2, 1, "T1078")
    assert parent.cases == ["AML.CS0002 Essai (2026)", "AML.CS0001 Vol (2025)"]
    assert parent.mitigations == ["AML.M0001 Filtrer"]
    assert parent.tactics == child.tactics == ["Execution"]
    assert (child.case_count, child.mitigations, child.attack_id) == (2, [], None)
    assert child.summary.endswith("Phrase.")
    assert len(child.summary) <= 400


def test_written_catalogue_reads_back_identical(tmp_path: Path) -> None:
    rows = build.build(published(), RETRIEVED)
    build.write(rows, tmp_path / "atlas.csv")
    with (tmp_path / "atlas.csv").open(encoding="utf-8", newline="") as file:
        assert [Technique.model_validate(row) for row in csv.DictReader(file)] == rows


def test_unknown_format_is_refused() -> None:
    with pytest.raises(ValueError, match="format"):
        build.build(published(**{"format-version": "7.0.0"}), RETRIEVED)


def test_only_the_published_file_is_accepted() -> None:
    transport = httpx2.MockTransport(lambda _: httpx2.Response(200, content=b"contenu"))
    expected = hashlib.sha256(b"contenu").hexdigest()
    assert build.download("2026.11", expected, transport) == b"contenu"
    with pytest.raises(ValueError, match="empreinte"):
        build.download("2026.11", "0" * 64, transport)
