"""Lit les tableaux de bord déployés et exécute leurs recherches comme le ferait le navigateur."""

import re
from collections.abc import Iterator
from xml.etree import ElementTree

from tests.splunk.server import APP, Splunk

VIEWS = (
    "mcp_security_overview",
    "mcp_threat_detection",
    "mcp_activity_monitoring",
    "mcp_soc_investigation",
    "mcp_threat_intelligence",
    "mcp_incident_response",
)
TOKEN = re.compile(r"\$(\w+)(\|s)?\$")


def deployed(splunk: Splunk, view: str) -> str:
    answer = splunk.client.get(f"{APP}/data/ui/views/{view}", params={"output_mode": "json"})
    answer.raise_for_status()
    return str(answer.json()["entry"][0]["content"]["eai:data"])


def searches(
    view: str, tokens: dict[str, str], kind: str | None = None
) -> Iterator[tuple[str, str]]:
    """Titre de chaque panneau et recherche complète, jetons remplacés comme par Splunk."""
    page = ElementTree.fromstring(view)  # noqa: S314  # nos propres fichiers, rendus par Splunk
    bases = {item.get("id"): item.findtext("query", "") for item in page.findall("search")}
    for panel in page.iter(kind):
        found = panel.find("search")
        if found is None or panel is page:
            continue
        query = found.findtext("query", "")
        if base := found.get("base"):
            query = f"{bases[base]} | {query}"
        title = panel.findtext("title") or panel.findtext("label") or panel.tag
        yield fill(title, tokens), fill(query, tokens)


def clicks(view: str) -> Iterator[tuple[str, dict[str, str]]]:
    """Recherche de chaque tableau cliquable, et champ de la ligne que retient chaque jeton."""
    for panel in ElementTree.fromstring(view).iter("table"):  # noqa: S314  # voir plus haut
        kept = {
            str(item.get("token")): (item.text or "").removeprefix("$row.").removesuffix("$")
            for item in panel.findall("drilldown//set")
        }
        if kept:
            yield panel.findtext("search/query", ""), kept


def choices(view: str, token: str) -> list[str]:
    """Valeurs fixes d'une liste déroulante, « toutes » exceptée."""
    page = ElementTree.fromstring(view)  # noqa: S314  # voir plus haut
    found = page.findall(f".//input[@token='{token}']/choice")
    return [str(item.get("value")) for item in found if item.get("value") != "*"]


def fill(query: str, tokens: dict[str, str]) -> str:
    return TOKEN.sub(
        lambda found: f'"{tokens[found[1]]}"' if found[2] else tokens[found[1]],
        query,
    )
