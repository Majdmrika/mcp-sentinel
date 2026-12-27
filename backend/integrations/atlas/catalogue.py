"""Catalogue MITRE ATLAS : ce que l'on sait publiquement d'une technique d'attaque contre l'IA.

Le fichier est celui que Splunk utilise (``mcp_atlas.csv``) : les deux disent donc la même chose.
Un contexte explique une alerte. Il ne prouve jamais, à lui seul, une compromission.
"""

import csv
import logging
from collections.abc import Iterable, Mapping, Sequence
from datetime import date
from pathlib import Path
from typing import Annotated, Any, Literal, Self

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field

logger = logging.getLogger(__name__)

FILE = Path(__file__).parents[3] / "splunk" / "apps" / "mcp_sentinel" / "lookups" / "mcp_atlas.csv"
# Séparateur des listes dans le CSV. Splunk les découpe avec split().
SEPARATOR = "|"
# Ordre de la matrice publiée par MITRE (ATLAS 2026.11), du repérage de la cible aux dégâts. Le CSV
# ne le porte pas. Un test signale une tactique apparue avec un nouveau catalogue.
TACTICS = (
    "Reconnaissance",
    "Resource Development",
    "AI Attack Adaptation",
    "Initial Access",
    "AI Model Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
)


def _split(value: object) -> object:
    return [part for part in value.split(SEPARATOR) if part] if isinstance(value, str) else value


def _empty_is_none(value: object) -> object:
    return None if value == "" else value


Listed = Annotated[list[str], BeforeValidator(_split)]


class Technique(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    technique_id: str = Field(pattern=r"^AML\.T\d{4}(\.\d{3})?$")
    technique_name: str = Field(min_length=1)
    tactics: Listed
    maturity: Literal["Feasible", "Demonstrated", "Realized"]
    summary: str = Field(min_length=1, max_length=400)
    # Cas publiés, sous-techniques comprises. « incident » : attaque réelle, hors recherche.
    case_count: int = Field(ge=0)
    incident_count: int = Field(ge=0)
    cases: Listed
    mitigations: Listed
    attack_id: Annotated[str | None, BeforeValidator(_empty_is_none)]
    modified: date
    url: str = Field(pattern=r"^https://atlas\.mitre\.org/techniques/AML\.T[\d.]+$")
    source: str
    source_version: str
    published: date
    retrieved: date
    expires: date


Status = Literal["current", "expired", "unknown", "unavailable"]


class ThreatContext(BaseModel):
    """Contexte joint à une alerte, avec sa source et ses dates.

    ``expired`` : le catalogue n'a pas été renouvelé à temps, le contexte reste donné.
    ``unknown`` : la technique n'existe pas dans le catalogue.
    ``unavailable`` : le catalogue n'a pas pu être lu.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    status: Status
    technique_id: str = Field(max_length=200)
    technique_name: str | None = None
    tactics: list[str] | None = None
    maturity: str | None = None
    case_count: int | None = None
    incident_count: int | None = None
    attack_id: str | None = None
    url: str | None = None
    source: str | None = None
    source_version: str | None = None
    published: date | None = None
    retrieved: date | None = None
    expires: date | None = None


class Catalogue:
    def __init__(self, techniques: Mapping[str, Technique] | None) -> None:
        """``None`` : catalogue illisible. Les alertes passent quand même, sans contexte."""
        self._techniques = techniques

    @classmethod
    def load(cls, path: Path = FILE) -> Self:
        """Lève ``OSError`` ou ``ValueError`` si le fichier manque ou n'est pas conforme."""
        with path.open(encoding="utf-8", newline="") as file:
            rows = [Technique.model_validate(row) for row in csv.DictReader(file)]
        techniques = {row.technique_id: row for row in rows}
        if not rows or len(techniques) != len(rows):
            raise ValueError("catalogue vide, ou technique présente deux fois")
        return cls(techniques)

    def __contains__(self, technique_id: str) -> bool:
        return technique_id in (self._techniques or {})

    def context(self, technique_id: str, today: date) -> ThreatContext:
        if self._techniques is None:
            return ThreatContext(status="unavailable", technique_id=technique_id)
        known = self._techniques.get(technique_id)
        if known is None:
            return ThreatContext(status="unknown", technique_id=technique_id)
        return ThreatContext(
            status="expired" if today > known.expires else "current",
            **known.model_dump(include=set(ThreatContext.model_fields)),
        )

    def describe(self, technique_id: str, today: date) -> dict[str, Any]:
        """Contexte complet pour un humain : avec le résumé, les cas publiés et les parades."""
        known = (self._techniques or {}).get(technique_id)
        details = known.model_dump(include={"summary", "cases", "mitigations"}) if known else {}
        return self.context(technique_id, today).model_dump() | details

    def by_tactic(self, seen: Iterable[tuple[Sequence[str], int]]) -> list[dict[str, Any]]:
        """Alertes de chaque tactique, dans l'ordre de la matrice, celles à zéro comprises.

        ``seen`` : combien d'alertes portent exactement ces techniques. Une alerte compte une fois
        par tactique, même si plusieurs de ses techniques y mènent.
        """
        known = self._techniques or {}
        named = {name for technique in known.values() for name in technique.tactics}
        groups = [(set(techniques), alerts) for techniques, alerts in seen]
        rows = []
        for name in (*TACTICS, *sorted(named - set(TACTICS))):
            members = {key for key, technique in known.items() if name in technique.tactics}
            rows.append(
                {
                    "name": name,
                    "known": len(members),
                    "techniques": sorted(set().union(*(found & members for found, _ in groups))),
                    "alerts": sum(alerts for found, alerts in groups if found & members),
                }
            )
        return rows if known else []

    def edition(self, today: date) -> dict[str, Any] | None:
        """Version du catalogue et sa date de péremption. ``None`` s'il est illisible."""
        if not self._techniques:
            return None
        first = next(iter(self._techniques.values()))
        return {
            "source": first.source,
            "version": first.source_version,
            "published": first.published,
            "retrieved": first.retrieved,
            "expires": first.expires,
            "expired": today > first.expires,
            "techniques": len(self._techniques),
        }


def load_catalogue() -> Catalogue:
    try:
        return Catalogue.load()
    except (OSError, ValueError) as error:
        # Une alerte sans contexte vaut mieux qu'une alerte perdue.
        logger.error("Catalogue ATLAS illisible, aucun contexte : %s", type(error).__name__)
        return Catalogue(None)
