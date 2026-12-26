"""Ce que chaque compte peut faire dans le vrai Splunk, et où les alertes ont le droit d'aller."""

from collections.abc import Iterator
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx2
import pytest

from backend.integrations.atlas.catalogue import Catalogue
from backend.integrations.splunk.config import SplunkSettings
from tests.splunk.dashboards import VIEWS, deployed, searches
from tests.splunk.server import APP, Splunk, ToContainer

DEPLOYED = Path(__file__).parents[2] / "splunk" / "apps" / "mcp_sentinel" / "default"


@pytest.fixture(scope="module")
def reader(secrets: Path, hec_settings: SplunkSettings) -> Iterator[Splunk]:
    """Splunk vu par le compte du récepteur d'alertes."""
    password = (secrets / "splunk_reader_password").read_text().strip()
    with httpx2.Client(
        base_url="https://splunk:8089",
        auth=("sentinel_reader", password),
        timeout=60,
        transport=ToContainer(verify=hec_settings.tls_context()),
    ) as client:
        yield Splunk(client)


def content(splunk: Splunk, path: str) -> dict[str, Any]:
    answer = splunk.client.get(path, params={"output_mode": "json"})
    answer.raise_for_status()
    found: dict[str, Any] = answer.json()["entry"][0]["content"]
    return found


def test_receiver_reads_the_rules_but_no_event(splunk: Splunk, reader: Splunk) -> None:
    assert len(reader.rules) == 15
    everything = "(index=* OR index=_*) | stats count"
    assert int(splunk.search(everything)[0]["count"]) > 0
    assert int(reader.search(everything)[0]["count"]) == 0


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("POST", f"{APP}/saved/searches/MCP-001%20Prompt%20Injection"),
        ("POST", "/services/authentication/users/sentinel_reader"),
        ("POST", "/services/data/indexes/mcp_security"),
        ("GET", "/servicesNS/nobody/splunk_httpinput/data/inputs/http"),
    ],
)
def test_receiver_can_change_nothing(reader: Splunk, method: str, path: str) -> None:
    changes = {"disabled": "1", "roles": "admin"}
    answer = reader.client.request(method, path, params={"output_mode": "json"}, data=changes)
    visible = answer.json().get("entry", []) if answer.status_code == 200 else []
    assert visible == [], answer.text[:300]


def test_analyst_only_searches_the_project_indexes(splunk: Splunk) -> None:
    role = content(splunk, "/services/authorization/roles/mcp_analyst")
    assert role["srchIndexesAllowed"] == ["mcp_*"]
    assert role["imported_roles"] == []
    writing = (
        "edit_",
        "delete_",
        "admin_",
        "run_collect",
        "run_mcollect",
        "schedule_",
        "rest_apps_m",
    )
    assert [name for name in role["capabilities"] if name.startswith(writing)] == []


def test_alerts_only_leave_for_sentinel(splunk: Splunk) -> None:
    webhook = content(splunk, f"{APP}/configs/conf-alert_actions/webhook")
    assert webhook["enable_allowlist"] in {True, "1", "true"}
    allowed = {value for name, value in webhook.items() if name.startswith("allowlist.")}
    assert allowed == {r"^http://alerts:8300/alerts$"}
    email = content(splunk, f"{APP}/configs/conf-alert_actions/email")
    assert email["allowedDomainList"] == "aucun.invalid"


@pytest.mark.parametrize("view", VIEWS)
def test_deployed_dashboard_is_the_one_in_the_repository(splunk: Splunk, view: str) -> None:
    source = (DEPLOYED / "data" / "ui" / "views" / f"{view}.xml").read_text(encoding="utf-8")
    assert deployed(splunk, view).strip() == source.strip()


@pytest.mark.parametrize("view", VIEWS)
def test_tiles_show_zero_when_nothing_happened(splunk: Splunk, view: str) -> None:
    tokens = {"gravite": "*", "agent": "*"}
    for title, query in searches(deployed(splunk, view), tokens, "single"):
        (row,) = splunk.search(query, earliest_time="946684800", latest_time="946684860")
        if "inputlookup" in query:
            # Âge du catalogue ATLAS : il ne dépend pas de la période choisie.
            expires = Catalogue.load().context("AML.T0053", date.min).expires
            assert expires is not None
            assert abs(int(row["jours"]) - (expires - datetime.now(UTC).date()).days) <= 1
        else:
            assert list(row.values()) == ["0"], title


def test_licence_use_is_watched(splunk: Splunk) -> None:
    watch = content(splunk, f"{APP}/saved/searches/{quote('Licence Splunk à 70 %')}")
    assert watch["is_scheduled"]
    search, limit = watch["search"].rsplit(">", 1)
    assert int(limit) == 350
    # Sur un mois : le jour même, rien n'a peut-être encore été indexé.
    assert splunk.search(f"{search}>=0", earliest_time="-30d")
    assert splunk.search(watch["search"], earliest_time="@d") == []
