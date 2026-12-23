"""Catalogue des outils approuvés.

Les définitions servies aux agents et le schéma qui valide leurs arguments viennent de ce catalogue,
jamais du serveur protégé : une description modifiée après coup n'atteint donc pas l'agent.
"""

import hashlib
import json
import logging
from collections.abc import Iterable
from functools import cached_property
from pathlib import Path
from typing import Any, Self

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError
from mcp.types import Tool
from pydantic import BaseModel, ConfigDict, ValidationError, model_validator
from referencing import Registry

logger = logging.getLogger(__name__)

MAX_REPORTED_ERRORS = 5


def canonical(value: Any) -> bytes:
    """Forme JSON unique d'une valeur, pour en calculer l'empreinte."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def fingerprint(tool: Tool) -> str:
    """Empreinte de toute la définition : nom, description, schémas, annotations, métadonnées."""
    return hashlib.sha256(canonical(_definition(tool))).hexdigest()


def _definition(tool: Tool) -> dict[str, Any]:
    return tool.model_dump(mode="json", by_alias=True, exclude_none=True)


class ApprovedTool(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    fingerprint: str
    definition: Tool

    @model_validator(mode="after")
    def _is_intact(self) -> Self:
        if fingerprint(self.definition) != self.fingerprint:
            raise ValueError(f"empreinte fausse pour l'outil {self.definition.name}")
        try:
            Draft202012Validator.check_schema(self.definition.input_schema)
        except SchemaError as exc:
            raise ValueError(f"schéma invalide pour l'outil {self.definition.name}") from exc
        return self

    @cached_property
    def _validator(self) -> Draft202012Validator:
        schema = self.definition.input_schema
        strict = {**schema, "additionalProperties": schema.get("additionalProperties", False)}
        # Registre vide : une référence externe n'est jamais téléchargée.
        return Draft202012Validator(strict, registry=Registry())

    def argument_errors(self, arguments: dict[str, Any]) -> list[str]:
        """Erreurs lisibles, sans recopier les valeurs reçues."""
        return [
            f"{error.json_path} : contrainte « {error.validator} » non respectée"
            for error, _ in zip(
                self._validator.iter_errors(arguments), range(MAX_REPORTED_ERRORS), strict=False
            )
        ]

    def argument_shape(self, arguments: dict[str, Any]) -> dict[str, str]:
        """Type et taille de chaque argument connu, jamais sa valeur."""
        known = self.definition.input_schema.get("properties", {})
        shape = {
            name: f"{type(value).__name__}({len(value)})"
            if isinstance(value, str | list | dict)
            else type(value).__name__
            for name, value in arguments.items()
            if name in known
        }
        unknown = len(arguments) - len(shape)
        return shape | ({"[inconnus]": str(unknown)} if unknown else {})


class Catalog(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    server: str
    tools: tuple[ApprovedTool, ...]

    @model_validator(mode="after")
    def _names_are_unique(self) -> Self:
        if len(self.by_name) != len(self.tools):
            raise ValueError("deux outils portent le même nom")
        return self

    @cached_property
    def by_name(self) -> dict[str, ApprovedTool]:
        return {tool.definition.name: tool for tool in self.tools}

    @classmethod
    def approve(cls, server: str, tools: Iterable[Tool]) -> Self:
        """Construit un catalogue à partir des définitions actuelles, à relire avant usage."""
        ordered = sorted(tools, key=lambda tool: tool.name)
        return cls(
            server=server,
            tools=tuple(ApprovedTool(fingerprint=fingerprint(t), definition=t) for t in ordered),
        )

    def to_json(self) -> str:
        document = {
            "server": self.server,
            "tools": [
                {"fingerprint": tool.fingerprint, "definition": _definition(tool.definition)}
                for tool in self.tools
            ],
        }
        return json.dumps(document, ensure_ascii=False, indent=2) + "\n"


def load_catalog(path: Path) -> Catalog | None:
    """Charge le catalogue. ``None`` s'il est absent ou altéré : l'appelant refuse alors tout."""
    try:
        return Catalog.model_validate_json(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, ValidationError) as exc:
        logger.error("Catalogue inutilisable, tout sera refusé : %s", exc)
        return None
