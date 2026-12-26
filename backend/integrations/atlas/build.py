"""Fabrique ``mcp_atlas.csv`` à partir de la publication officielle. Voir scripts/update-atlas.sh.

Seul moment où le projet va chercher le catalogue sur Internet : ni la passerelle, ni le récepteur
d'alertes, ni Splunk n'en ont besoin ensuite.
"""

import argparse
import csv
import hashlib
import json
import re
import sys
from collections.abc import Iterator, Mapping
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx2
import yaml

from backend.integrations.atlas.catalogue import FILE, SEPARATOR, Catalogue, Technique

SOURCE = Path(__file__).with_name("source.json")
ADDRESS = "https://github.com/mitre-atlas/atlas-data/releases/download/v{0}/ATLAS-{0}.yaml"
MAX_BYTES = 20_000_000
# Le format 6 décrit les liens entre objets dans une table à part.
FORMAT = "6."
# MITRE publie environ une version par mois : trois versions manquées, et le contexte est périmé.
LIFETIME = timedelta(days=90)
MAX_SUMMARY = 400
MAX_CASES = 5


def download(version: str, sha256: str, transport: httpx2.BaseTransport | None = None) -> bytes:
    with httpx2.Client(follow_redirects=True, timeout=60, transport=transport) as client:
        answer = client.get(ADDRESS.format(version))
        answer.raise_for_status()
    found = hashlib.sha256(answer.content).hexdigest()
    if len(answer.content) > MAX_BYTES or found != sha256:
        raise ValueError(f"empreinte inattendue pour ATLAS {version} : {found}")
    return answer.content


def _plain(text: str) -> str:
    """Une ligne de texte simple : les liens Markdown sont remplacés par leur intitulé."""
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)
    return " ".join(text.replace(SEPARATOR, "/").split())


def _summary(description: str) -> str:
    """Premier paragraphe, coupé à la dernière phrase entière qui tient."""
    text = _plain(re.split(r"\n\s*\n", description.strip())[0])
    if len(text) <= MAX_SUMMARY:
        return text
    kept = text[: MAX_SUMMARY - 1]
    end = kept.rfind(". ")
    return kept[: end + 1] if end > 0 else kept.rsplit(" ", 1)[0] + "…"


def _sources(
    data: Mapping[str, Any], kind: str, prefix: str, targets: set[str]
) -> Iterator[Mapping[str, Any]]:
    """Objets du catalogue reliés à l'une de ces techniques, chacun une fois."""
    table = data["case-studies"] if prefix == "AML.CS" else data["mitigations"]
    for source, links in data["relationships"].items():
        if source.startswith(prefix) and any(
            link["target"] in targets for link in links.get(kind, ())
        ):
            yield table[source]


def build(data: Mapping[str, Any], retrieved: date) -> list[Technique]:
    if not str(data.get("format-version", "")).startswith(FORMAT):
        raise ValueError(f"format ATLAS non pris en charge : {data.get('format-version')}")
    collection = data["collection"]
    rows = []
    for identifier, item in sorted(data["techniques"].items()):
        parent = identifier.rsplit(".", 1)[0] if identifier.count(".") == 2 else None
        family = {name for name in data["techniques"] if name.startswith(f"{identifier}.")}
        cases = sorted(
            _sources(data, "employs", "AML.CS", {identifier} | family),
            key=lambda case: (str(case["start-date"]), case["id"]),
            reverse=True,
        )
        links = data["relationships"].get(identifier, {}).get("achieves", ())
        if parent and not links:  # Une sous-technique hérite des tactiques de sa technique.
            links = data["relationships"].get(parent, {}).get("achieves", ())
        rows.append(
            Technique(
                technique_id=identifier,
                # Seul, « AI Agent Tool » ne dit rien : la technique mère est nommée aussi.
                technique_name=": ".join(
                    _plain(data["techniques"][name]["name"])
                    for name in (parent, identifier)
                    if name
                ),
                tactics=[_plain(data["tactics"][link["target"]]["name"]) for link in links],
                maturity=item["maturity"],
                summary=_summary(item["description"]),
                case_count=len(cases),
                incident_count=sum(case["type"] == "Incident" for case in cases),
                cases=[
                    f"{case['id']} {_plain(case['name'])} ({str(case['start-date'])[:4]})"
                    for case in cases[:MAX_CASES]
                ],
                mitigations=[
                    f"{found['id']} {_plain(found['name'])}"
                    for found in _sources(data, "mitigates", "AML.M", {identifier})
                ],
                attack_id=item.get("attack-reference", {}).get("id"),
                modified=item["modified-date"],
                url=f"https://atlas.mitre.org/techniques/{identifier}",
                source=f"MITRE {collection['name']}",
                source_version=collection["version"],
                published=collection["modified-date"],
                retrieved=retrieved,
                expires=retrieved + LIFETIME,
            )
        )
    return rows


def write(rows: list[Technique], path: Path) -> None:
    with path.open("w", encoding="utf-8", newline="") as file:
        output = csv.DictWriter(file, list(Technique.model_fields), lineterminator="\n")
        output.writeheader()
        for row in rows:
            fields = row.model_dump(mode="json")
            output.writerow(
                {
                    name: SEPARATOR.join(value) if isinstance(value, list) else value
                    for name, value in fields.items()
                }
            )


def main() -> None:
    parser = argparse.ArgumentParser(description="Renouvelle le catalogue MITRE ATLAS.")
    parser.add_argument("version", nargs="?", help="par exemple 2026.12 ; sans elle, la même")
    parser.add_argument("sha256", nargs="?", help="empreinte publiée avec la version")
    chosen = parser.parse_args()
    if chosen.version and not chosen.sha256:
        parser.error("donner aussi l'empreinte SHA-256 publiée avec cette version")

    source = json.loads(SOURCE.read_text(encoding="utf-8"))
    if chosen.version:
        source |= {"version": chosen.version, "sha256": chosen.sha256.removeprefix("sha256:")}
        source["retrieved"] = datetime.now(UTC).date().isoformat()
    try:
        content = download(source["version"], source["sha256"])
        # yaml.safe_load, avec l'analyseur en C : le fichier dépasse un mégaoctet.
        data = yaml.load(content, Loader=yaml.CSafeLoader)
        rows = build(data, date.fromisoformat(source["retrieved"]))
    except (httpx2.HTTPError, yaml.YAMLError, KeyError, ValueError) as error:
        sys.exit(f"ERREUR : catalogue inchangé. {type(error).__name__} : {error}")
    draft = FILE.with_suffix(".tmp")
    write(rows, draft)
    Catalogue.load(draft)
    draft.replace(FILE)
    SOURCE.write_text(json.dumps(source, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    summary = f"ATLAS {source['version']} : {len(rows)} techniques"
    sys.stdout.write(f"{summary}, valables jusqu'au {rows[0].expires}.\n")


if __name__ == "__main__":
    main()
