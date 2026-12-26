"""Les recherches de la console, avec son propre compte, dans le vrai Splunk.

Les chiffres sont comparés à une recherche écrite autrement, faite avec le compte d'administration.
"""

from collections import Counter
from collections.abc import AsyncIterator
from datetime import datetime
from pathlib import Path
from typing import get_args
from uuid import UUID, uuid4

import pytest

from backend.gateway.events import EventType
from backend.integrations.splunk.config import ConsoleSplunkSettings, SplunkSettings
from backend.integrations.splunk.reader import SplunkUnavailableError
from backend.integrations.splunk.search import SplunkSearch
from backend.services import activity
from backend.services.activity import PAGE_SIZE, EventFilter, Period
from tests.splunk.server import APP, Splunk, ToContainer
from tests.splunk.test_access import content

MONTH: Period = "30d"
CALLS = '(index=mcp_gateway OR index=mcp_security) event_type="mcp_tool_decision" `mcp_scope`'


@pytest.fixture
async def console(secrets: Path, hec_settings: SplunkSettings) -> AsyncIterator[SplunkSearch]:
    settings = ConsoleSplunkSettings.model_validate(
        {
            "console_password": (secrets / "splunk_console_password").read_text().strip(),
            "ca_file": secrets / "splunk_ca",
        }
    )
    transport = ToContainer(verify=hec_settings.tls_context()).asynchronous
    async with SplunkSearch(settings, transport) as search:
        yield search


def counted(splunk: Splunk, spl: str) -> int:
    (row,) = splunk.search(f"{spl} | dedup event_id | stats count", earliest_time="-30d")
    return int(row["count"])


# --- Ce que le compte peut faire ---


async def test_console_only_sees_the_project(splunk: Splunk, console: SplunkSearch) -> None:
    role = content(splunk, "/services/authorization/roles/mcp_console")
    assert role["srchIndexesAllowed"] == ["mcp_*"]
    assert role["imported_roles"] == []
    writing = ("edit_", "delete_", "admin_", "run_", "schedule_", "change_", "rest_apps_m")
    assert [name for name in role["capabilities"] if name.startswith(writing)] == []
    assert counted(splunk, "index=mcp_*") > 0
    others = "(index=* OR index=_*) NOT index=mcp_* | stats count"
    assert (await console.rows(others, "-30d"))[0]["count"] == "0"


@pytest.mark.parametrize(
    "spl",
    [
        "index=mcp_* | head 1 | delete",
        "index=mcp_* | head 1 | collect index=mcp_security",
        "| makeresults | outputlookup mcp_rules.csv",
        '| makeresults | sendemail to="a@example.invalid"',
        '| rest /services/authentication/users | where title!="sentinel_console" | stats count',
    ],
)
async def test_console_account_can_write_nothing(console: SplunkSearch, spl: str) -> None:
    try:
        rows = await console.rows(spl, "-30d")
    except SplunkUnavailableError:
        return
    # Splunk rend parfois un résultat vide au lieu d'un refus.
    assert rows in ([], [{"count": "0"}]), rows


def test_console_account_can_change_nothing(splunk: Splunk, secrets: Path) -> None:
    password = (secrets / "splunk_console_password").read_text().strip()
    for path in (
        f"{APP}/saved/searches/MCP-001%20Prompt%20Injection",
        "/services/authentication/users/sentinel_console",
        "/services/data/indexes/mcp_security",
    ):
        answer = splunk.client.post(
            path,
            auth=("sentinel_console", password),
            data={"disabled": "1", "password": "x" * 20, "oldpassword": password},
        )
        assert answer.status_code in {400, 403, 404}, (path, answer.status_code)


# --- Ce que chaque page affiche ---


async def test_timeline_and_refusals_count_every_call(
    splunk: Splunk, console: SplunkSearch
) -> None:
    timeline = await activity.timeline(console, MONTH)
    assert 28 <= len(timeline) <= 32
    calls = sum(point["allow"] + point["require_approval"] + point["deny"] for point in timeline)
    assert calls == counted(splunk, CALLS) > 0
    refused = sum(row["count"] for row in await activity.refusals(console, MONTH))
    assert refused == sum(point["deny"] for point in timeline) > 0


async def test_agents_and_tools_share_the_same_calls(console: SplunkSearch) -> None:
    agents = await activity.agents(console, MONTH)
    tools = await activity.tools(console, MONTH)
    assert "agent-rh" in agents
    assert "read_sensitive_file" in tools
    assert sum(row["calls"] for row in agents.values()) == sum(
        row["calls"] for row in tools.values()
    )
    for row in (*agents.values(), *tools.values()):
        assert 0 <= row["refused"] <= row["calls"]


async def test_events_are_complete_and_paged(splunk: Splunk, console: SplunkSearch) -> None:
    wanted = EventFilter(period=MONTH, agent="agent-rh", decision="deny")
    first = await activity.events(console, wanted)
    assert first.total == counted(
        splunk, 'index=mcp_* agent_id="agent-rh" decision=deny `mcp_scope`'
    )
    assert {(e["agent_id"], e["decision"]) for e in first.events} == {("agent-rh", "deny")}
    everything = EventFilter(period=MONTH)
    pages = [
        (await activity.events(console, everything.model_copy(update={"page": page}))).events
        for page in (1, 2)
    ]
    assert [len(page) for page in pages] == [PAGE_SIZE, PAGE_SIZE]
    seen = [event["event_id"] for page in pages for event in page]
    assert len(set(seen)) == 2 * PAGE_SIZE
    times = [event["timestamp"] for page in pages for event in page]
    assert times == sorted(times, reverse=True)


@pytest.mark.parametrize("text", ["salaires.csv", "agent-rh", "sensitive/salaires.csv"])
async def test_text_search_finds_what_is_written(console: SplunkSearch, text: str) -> None:
    found = await activity.events(console, EventFilter(period=MONTH, text=text))
    assert found.total > 0
    assert all(text in str(event) for event in found.events)


async def test_a_name_that_looks_like_spl_is_only_a_name(console: SplunkSearch) -> None:
    for word in ("NOT", "OR", "index:_internal", "a' OR 'b"):
        found = await activity.events(console, EventFilter(period=MONTH, agent=word))
        assert found.events == []


async def test_decisions_of_an_alert_are_those_of_its_events(console: SplunkSearch) -> None:
    wanted = EventFilter(period=MONTH, event_type=EventType.TOOL_DECISION)
    calls = (await activity.events(console, wanted)).events[:20]
    times = sorted(datetime.fromisoformat(call["timestamp"]) for call in calls)
    known, empty = uuid4(), uuid4()
    decided = await activity.decisions_of(
        console,
        [
            {
                "alert_id": known,
                "event_ids": [UUID(call["event_id"]) for call in calls],
                "first_seen": times[0],
                "last_seen": times[-1],
            },
            {"alert_id": empty, "event_ids": []},
        ],
    )
    assert decided == {known: Counter(call["decision"] for call in calls)}


async def test_every_index_and_rule_is_listed(splunk: Splunk, console: SplunkSearch) -> None:
    indexes = {row["index"]: row["events"] for row in await activity.indexes(console)}
    assert len(indexes) == 6
    assert min(indexes.values()) > 0
    assert 14 <= len(await activity.ingestion(console)) <= 16
    delay = await activity.delay(console)
    assert delay["median"] is not None
    assert delay["p95"] is not None
    assert delay["p95"] >= delay["median"] >= 0
    rules = await console.rules()
    assert {rule["rule_id"] for rule in rules} == set(splunk.rules)
    assert all(rule["enabled"] and rule["scheduled"] for rule in rules)
    assert (await console.version()).startswith("10.")
    assert await console.hec_healthy()


@pytest.mark.parametrize("period", get_args(Period))
async def test_every_period_is_accepted(console: SplunkSearch, period: Period) -> None:
    assert len(await activity.timeline(console, period)) <= 32
