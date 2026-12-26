"""Inventaire des outils : ramène un appel à une opération sur une ressource, qu'OPA peut juger."""

import logging
import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any, Literal, Self

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    model_validator,
)

from backend.core.verdicts import Operation, Sensitivity

logger = logging.getLogger(__name__)

# Liste fermée de caractères : ni « .. », ni « \ », ni « % », ni Unicode ambigu, ni fichier caché.
_SEGMENT = r"[A-Za-z0-9][A-Za-z0-9._-]*"
_SAFE_PATH = re.compile(rf"{_SEGMENT}(/{_SEGMENT})*")
_TEMPLATE = re.compile(rf"(?P<folder>{_SEGMENT})/\{{(?P<argument>[a-z_]+)\}}")
# Ce qu'une personne écrit par habitude dans un nom de fichier. Refusé, mais pas suspect.
_ORDINARY_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._'’()-]*")
MAX_RESOURCE_LENGTH = 200


class UnsafeNameError(ValueError):
    """Le nom essaie peut-être de désigner autre chose que ce qu'il montre."""


def _ordinary(name: str) -> bool:
    """Un simple nom de fichier, avec des espaces ou des accents, sans dossier ni « .. »."""
    letters = "".join(c for c in unicodedata.normalize("NFD", name) if not unicodedata.combining(c))
    return ".." not in name and _ORDINARY_NAME.fullmatch(letters) is not None


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Results(_Strict):
    """Champs qui nomment, dans chaque résultat d'une recherche, le document dont il vient."""

    folder: str = Field(pattern=r"^[a-z_]+$")
    path: str = Field(pattern=r"^[a-z_]+$")


class ToolBinding(_Strict):
    operation: Operation
    sensitivity: Sensitivity
    resource: str | None = Field(default=None, pattern=f"^{_TEMPLATE.pattern}$")
    results: Results | None = None

    @model_validator(mode="after")
    def _results_of_a_search_are_identified(self) -> Self:
        if (self.operation == "search") is not (self.results is not None):
            raise ValueError("« results » est obligatoire pour une recherche, et pour elle seule")
        return self

    @property
    def target(self) -> str | None:
        """Argument qui nomme la ressource visée, si l'outil en vise une."""
        template = _TEMPLATE.fullmatch(self.resource or "")
        return template["argument"] if template else None

    def resolve(self, arguments: dict[str, Any]) -> str | None:
        """Ressource visée par l'appel. Lève ``ValueError`` si son nom n'est pas accepté."""
        if self.resource is None:
            return None
        template = _TEMPLATE.fullmatch(self.resource)
        if template is None:  # exclu par la validation du champ
            raise ValueError("modèle de ressource invalide")
        value = arguments.get(template["argument"])
        if not isinstance(value, str) or len(value) > MAX_RESOURCE_LENGTH:
            raise UnsafeNameError("nom de ressource absent ou trop long")
        if not _SAFE_PATH.fullmatch(value):
            if _ordinary(value):
                raise ValueError("espace ou accent dans un nom de ressource")
            raise UnsafeNameError("nom de ressource non sûr")
        return f"{template['folder']}/{value}"


@dataclass(frozen=True, slots=True)
class Reading:
    """Lecture d'un document, telle que l'agent la demanderait lui-même."""

    tool: str
    arguments: dict[str, Any]
    binding: ToolBinding
    resource: str


class Inventory(_Strict):
    version: Literal[1]
    tools: dict[str, ToolBinding] = Field(min_length=1)
    # Tout autre domaine est une destination externe pour la détection d'exfiltration.
    internal_domains: tuple[Annotated[str, StringConstraints(pattern=r"^[a-z0-9.-]{3,253}$")], ...]

    def reading_of(self, results: Results, found: object) -> Reading | None:
        """Lecture équivalente à un résultat de recherche. ``None`` s'il n'est pas identifiable."""
        if not isinstance(found, dict):
            return None
        for name, binding in self.tools.items():
            template = _TEMPLATE.fullmatch(binding.resource or "")
            if binding.operation != "read" or template is None:
                continue
            if template["folder"] == found.get(results.folder):
                arguments = {template["argument"]: found.get(results.path)}
                try:
                    resource = binding.resolve(arguments)
                except ValueError:
                    return None
                return Reading(name, arguments, binding, resource) if resource else None
        return None


def load_inventory(path: Path) -> Inventory | None:
    """Charge l'inventaire. ``None`` s'il est absent ou invalide : tout est alors refusé."""
    try:
        return Inventory.model_validate(yaml.safe_load(path.read_bytes()))
    except (OSError, ValidationError, yaml.YAMLError) as exc:
        logger.error("Inventaire des outils inutilisable, tout sera refusé : %s", exc)
        return None
