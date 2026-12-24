"""Contrôle d'accès provisoire : refus par défaut, règles lues dans policies/gateway/access.yaml.

OPA remplacera ce module en Phase 5. L'interface restera la même : un agent, un outil et ses
arguments entrent, une décision sort.
"""

import hashlib
import logging
import re
from dataclasses import dataclass
from enum import StrEnum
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

from backend.core.verdicts import Decision, Sensitivity

logger = logging.getLogger(__name__)

# Liste fermée de caractères : ni « .. », ni « \ », ni « % », ni Unicode ambigu, ni fichier caché.
_SEGMENT = r"[A-Za-z0-9][A-Za-z0-9._-]*"
_SAFE_PATH = re.compile(rf"{_SEGMENT}(/{_SEGMENT})*")
_TEMPLATE = re.compile(rf"(?P<folder>{_SEGMENT})/\{{(?P<argument>[a-z_]+)\}}")
MAX_RESOURCE_LENGTH = 200

ResourcePattern = Annotated[str, StringConstraints(pattern=rf"^{_SEGMENT}(/{_SEGMENT})*(/\*)?$")]


class Reason(StrEnum):
    """Motif d'une décision, inscrit au journal."""

    PERMITTED = "permitted"
    APPROVAL_REQUIRED = "approval_required"
    POLICY_UNAVAILABLE = "policy_unavailable"
    CATALOG_UNAVAILABLE = "catalog_unavailable"
    UPSTREAM_UNAVAILABLE = "upstream_unavailable"
    UNKNOWN_AGENT = "unknown_agent"
    QUOTA_EXCEEDED = "quota_exceeded"
    TOOL_NOT_IN_CATALOG = "tool_not_in_catalog"
    TOOL_NOT_PERMITTED = "tool_not_permitted"
    TOOL_QUARANTINED = "tool_quarantined"
    INVALID_ARGUMENTS = "invalid_arguments"
    UNSAFE_RESOURCE_NAME = "unsafe_resource_name"
    RESOURCE_NOT_PERMITTED = "resource_not_permitted"
    # Décisions du moteur de sécurité.
    RISK_TOO_HIGH = "risk_too_high"
    RISK_REQUIRES_APPROVAL = "risk_requires_approval"
    DETECTION_UNAVAILABLE = "detection_unavailable"


@dataclass(frozen=True, slots=True)
class Verdict:
    decision: Decision
    reason: Reason
    resource: str | None = None

    @classmethod
    def deny(cls, reason: Reason, resource: str | None = None) -> Self:
        return cls(Decision.DENY, reason, resource)


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ToolBinding(_Strict):
    sensitivity: Sensitivity
    resource: str | None = Field(default=None, pattern=f"^{_TEMPLATE.pattern}$")

    def resolve(self, arguments: dict[str, Any]) -> str | None:
        """Ressource visée par l'appel. Lève ``ValueError`` si son nom n'est pas sûr."""
        if self.resource is None:
            return None
        template = _TEMPLATE.fullmatch(self.resource)
        if template is None:  # exclu par la validation du champ
            raise ValueError("modèle de ressource invalide")
        value = arguments.get(template["argument"])
        if not isinstance(value, str) or len(value) > MAX_RESOURCE_LENGTH:
            raise ValueError("nom de ressource absent ou trop long")
        if not _SAFE_PATH.fullmatch(value):
            raise ValueError("nom de ressource non sûr")
        return f"{template['folder']}/{value}"


class Rule(_Strict):
    tool: str
    resources: tuple[ResourcePattern, ...] = ()
    decision: Literal[Decision.ALLOW, Decision.REQUIRE_APPROVAL] = Decision.ALLOW

    def covers(self, resource: str | None) -> bool:
        if resource is None:
            return not self.resources
        return any(
            resource.rpartition("/")[0] == pattern[:-2]
            if pattern.endswith("/*")
            else resource == pattern
            for pattern in self.resources
        )


class Role(_Strict):
    requests_per_minute: int = Field(ge=1, le=600)
    rules: tuple[Rule, ...] = Field(min_length=1)


class AccessPolicy(_Strict):
    version: Literal[1]
    agents: dict[str, str]
    tools: dict[str, ToolBinding]
    roles: dict[str, Role]
    # Tout autre domaine est une destination externe pour la détection d'exfiltration.
    internal_domains: tuple[Annotated[str, StringConstraints(pattern=r"^[a-z0-9.-]{3,253}$")], ...]
    # Empreinte du fichier : dit quelle version de la politique a pris une décision.
    policy_id: str

    @model_validator(mode="after")
    def _is_consistent(self) -> Self:
        for agent, role in self.agents.items():
            if role not in self.roles:
                raise ValueError(f"rôle inconnu pour {agent} : {role}")
        for name, role_rules in self.roles.items():
            for rule in role_rules.rules:
                binding = self.tools.get(rule.tool)
                if binding is None:
                    raise ValueError(f"outil inconnu dans le rôle {name} : {rule.tool}")
                if (binding.resource is None) != (not rule.resources):
                    raise ValueError(f"ressources à préciser, ou à retirer : {name}, {rule.tool}")
        return self

    def role_of(self, agent_id: str) -> Role | None:
        return self.roles.get(self.agents.get(agent_id, ""))

    def may_use(self, agent_id: str, tool: str) -> bool:
        role = self.role_of(agent_id)
        return role is not None and any(rule.tool == tool for rule in role.rules)

    def is_reserved(self, agent_id: str, tool: str, resource: str | None) -> bool:
        """Vrai si un autre rôle possède ce droit."""
        return any(
            rule.tool == tool and (resource is None or rule.covers(resource))
            for name, role in self.roles.items()
            if name != self.agents.get(agent_id)
            for rule in role.rules
        )

    def decide(self, agent_id: str, tool: str, arguments: dict[str, Any]) -> Verdict:
        role = self.role_of(agent_id)
        if role is None:
            return Verdict.deny(Reason.UNKNOWN_AGENT)
        rules = [rule for rule in role.rules if rule.tool == tool]
        binding = self.tools.get(tool)
        if binding is None or not rules:
            return Verdict.deny(Reason.TOOL_NOT_PERMITTED)
        try:
            resource = binding.resolve(arguments)
        except ValueError:
            return Verdict.deny(Reason.UNSAFE_RESOURCE_NAME)
        matching = [rule for rule in rules if rule.covers(resource)]
        if not matching:
            return Verdict.deny(Reason.RESOURCE_NOT_PERMITTED, resource)
        # Deux règles pour la même ressource : la plus restrictive l'emporte.
        if any(rule.decision is Decision.REQUIRE_APPROVAL for rule in matching):
            return Verdict(Decision.REQUIRE_APPROVAL, Reason.APPROVAL_REQUIRED, resource)
        return Verdict(Decision.ALLOW, Reason.PERMITTED, resource)


def load_policy(path: Path) -> AccessPolicy | None:
    """Charge la politique. ``None`` si elle est absente ou invalide : tout est alors refusé."""
    try:
        raw = path.read_bytes()
        document = yaml.safe_load(raw)
        if not isinstance(document, dict) or "policy_id" in document:
            raise ValueError("structure inattendue")
        digest = hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest()
        return AccessPolicy.model_validate(document | {"policy_id": f"access:{digest[:12]}"})
    except (OSError, ValueError, ValidationError, yaml.YAMLError) as exc:
        logger.error("Politique d'accès inutilisable, tout sera refusé : %s", exc)
        return None
