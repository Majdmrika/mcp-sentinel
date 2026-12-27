"""Les 23 règles, exécutées par Splunk sur des événements réellement indexés."""

import csv
import re
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest

from backend.integrations.splunk.alerts import Alert
from tests.splunk.cases import NEGATIVE, POSITIVE, Case, Story
from tests.splunk.server import Splunk

LOOKUP = Path(__file__).parents[2] / "splunk" / "apps" / "mcp_sentinel" / "lookups"
RUN = uuid4().hex[:8]
CASES = [(*case, True) for case in POSITIVE] + [(*case, False) for case in NEGATIVE]
NAMES = [
    f"{rule} {'détecte' if expected else 'ignore'} {title}" for rule, title, _, expected in CASES
]


def build(position: int, case: Case) -> Story:
    story = Story(f"test-{RUN}-{position}")
    case(story)
    return story


STORIES = [build(position, case) for position, (_, _, case, _) in enumerate(CASES)]


@pytest.fixture(scope="module")
def indexed(splunk: Splunk, send: Callable[..., None]) -> dict[str, int]:
    """Nombre d'événements distincts visibles dans Splunk, par essai."""
    # Tout est envoyé deux fois : c'est ce que ferait l'expéditeur après une coupure.
    send([event for story in STORIES for event in story.events], times=2)
    wanted = sum(len(story.events) for story in STORIES)
    query = (
        f'index=mcp_* index!=mcp_detection environment="test-{RUN}-*" '
        "| stats dc(event_id) as events count by environment"
    )
    for _ in range(30):
        rows = splunk.search(query)
        if sum(int(row["count"]) for row in rows) == 2 * wanted:
            break
        time.sleep(1)
    return {row["environment"]: int(row["events"]) for row in rows}


@pytest.mark.parametrize("position", range(len(CASES)), ids=NAMES)
def test_rule(splunk: Splunk, indexed: dict[str, int], position: int) -> None:
    rule, _, _, expected = CASES[position]
    story = STORIES[position]
    # Sans cette preuve, un essai négatif réussirait aussi avec un Splunk vide.
    assert indexed[story.environment] == len(story.events)
    found = splunk.run_rule(rule, story.environment)
    assert len(found) == (1 if expected else 0), [row.get("evidence") for row in found]
    if expected:
        (alert,) = found
        assert alert["alert_key"].startswith(f"{rule}:")
        assert alert["evidence"]
        # L'analyste ne lit que ce qui compte : pas de « 0 refus ».
        assert not re.search(r"(^|, )0 ", alert["evidence"])
        # Ce que le récepteur exige : une ligne refusée ici serait une alerte jamais transmise.
        assert Alert.model_validate(alert).event_count <= len(story.events)


def test_every_rule_is_deployed_scheduled_and_tested_both_ways(splunk: Splunk) -> None:
    with (LOOKUP / "mcp_rules.csv").open(encoding="utf-8") as file:
        reference = {row["rule_id"]: row for row in csv.DictReader(file)}
    assert len(reference) == 23
    assert set(splunk.rules) == set(reference)
    assert {case[0] for case in POSITIVE} == {case[0] for case in NEGATIVE} == set(reference)
    levels = {"low": 3, "medium": 4, "high": 5, "critical": 6}
    for rule, saved in splunk.rules.items():
        assert saved["is_scheduled"], rule
        assert int(saved["alert.severity"]) == levels[reference[rule]["severity"]], rule
        assert saved["alert.suppress.fields"] == "alert_key, alert_state", rule


def test_rule_speaks_again_only_when_the_attack_changes(
    splunk: Splunk, send: Callable[..., None]
) -> None:
    """Splunk se tait sur un couple alert_key et alert_state déjà signalé."""
    story = Story(f"test-{RUN}-etat")
    now = (datetime.now(UTC) - story.start).total_seconds()

    def attack(*minutes_ago: float) -> dict[str, Any]:
        for minutes in minutes_ago:
            story.refused(now - minutes * 60)
        send(story.events[-len(minutes_ago) :])
        for _ in range(30):
            rows = splunk.run_rule("MCP-002", story.environment)
            if rows and int(rows[0]["event_count"]) == len(story.events):
                return rows[0]
            time.sleep(1)
        raise AssertionError("événements jamais visibles dans Splunk")

    finished = attack(40, 39, 38, 37, 36)
    assert finished["alert_state"].startswith("finie ")
    # Le plus vieil événement sort de la période relue : le compte baisse, l'attaque n'a pas changé.
    since = str(story.events[1].timestamp.timestamp())
    (older,) = splunk.run_rule("MCP-002", story.environment, earliest_time=since)
    assert (older["event_count"], older["alert_state"]) == ("4", finished["alert_state"])
    # Un événement arrivé en retard, puis une reprise : même alerte, nouvel état.
    late, again = attack(38.5), attack(0.5)
    assert late["alert_state"] not in {finished["alert_state"], again["alert_state"]}
    assert again["alert_state"].startswith("en cours ")
    assert finished["alert_key"] == late["alert_key"] == again["alert_key"]
