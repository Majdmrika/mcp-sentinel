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
)
TOKEN = re.compile(r"\$(\w+)(\|s)?\$")


def deployed(splunk: Splunk, view: str) -> str:
    answer = splunk.client.get(f"{APP}/data/ui/views/{view}", params={"output_mode": "json"})
    answer.raise_for_status()
    return str(answer.json()["entry"][0]["content"]["eai:data"])


def searches(view: str, tokens: dict[str, str]) -> Iterator[tuple[str, str]]:
    """Titre de chaque panneau et recherche complète, jetons remplacés comme par Splunk."""

    def value(found: re.Match[str]) -> str:
        name, quoted = found.groups()
        return f'"{tokens[name]}"' if quoted else tokens[name]

    page = ElementTree.fromstring(view)  # noqa: S314  # nos propres fichiers, rendus par Splunk
    bases = {item.get("id"): item.findtext("query", "") for item in page.findall("search")}
    for panel in page.iter():
        found = panel.find("search")
        if found is None or panel is page:
            continue
        query = found.findtext("query", "")
        if base := found.get("base"):
            query = f"{bases[base]} | {query}"
        title = panel.findtext("title") or panel.findtext("label") or panel.tag
        yield TOKEN.sub(value, title), TOKEN.sub(value, query)
