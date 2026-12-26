"""Vocabulaire commun au contrôle d'accès, au moteur de sécurité et aux événements."""

from dataclasses import dataclass
from enum import StrEnum
from typing import Literal, Self

Sensitivity = Literal["public", "internal", "sensitive", "critical"]
Operation = Literal["list", "search", "read", "execute"]


class Decision(StrEnum):
    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"


_STRICTNESS = {Decision.ALLOW: 0, Decision.REQUIRE_APPROVAL: 1, Decision.DENY: 2}


def strictest(first: Decision, second: Decision) -> Decision:
    return max(first, second, key=_STRICTNESS.__getitem__)


class Reason(StrEnum):
    """Motif d'une décision, inscrit au journal."""

    PERMITTED = "permitted"
    APPROVAL_REQUIRED = "approval_required"
    # Refus d'OPA (policies/rego/mcp_sentinel/authz.rego).
    UNKNOWN_AGENT = "unknown_agent"
    UNKNOWN_USER = "unknown_user"
    USER_NOT_PERMITTED = "user_not_permitted"
    INVALID_REQUEST = "invalid_request"
    FORBIDDEN_OPERATION = "forbidden_operation"
    TOOL_NOT_PERMITTED = "tool_not_permitted"
    RESOURCE_NOT_PERMITTED = "resource_not_permitted"
    CLEARANCE_TOO_LOW = "clearance_too_low"
    NO_MATCHING_RULE = "no_matching_rule"
    # Refus de la passerelle.
    POLICY_UNAVAILABLE = "policy_unavailable"
    POLICY_NOT_APPROVED = "policy_not_approved"
    CATALOG_UNAVAILABLE = "catalog_unavailable"
    UPSTREAM_UNAVAILABLE = "upstream_unavailable"
    QUOTA_EXCEEDED = "quota_exceeded"
    TOOL_NOT_IN_CATALOG = "tool_not_in_catalog"
    TOOL_QUARANTINED = "tool_quarantined"
    INVALID_ARGUMENTS = "invalid_arguments"
    UNSAFE_RESOURCE_NAME = "unsafe_resource_name"
    # Refusé aussi, mais sans rien de suspect : une espace ou un accent.
    INVALID_RESOURCE_NAME = "invalid_resource_name"
    # Décisions du moteur de sécurité.
    RISK_TOO_HIGH = "risk_too_high"
    RISK_REQUIRES_APPROVAL = "risk_requires_approval"
    DETECTION_UNAVAILABLE = "detection_unavailable"
    # Suites d'une demande d'approbation.
    APPROVED_BY_HUMAN = "approved_by_human"
    REFUSED_BY_HUMAN = "refused_by_human"
    TOO_MANY_APPROVALS = "too_many_approvals"


@dataclass(frozen=True, slots=True)
class Verdict:
    decision: Decision
    reason: Reason
    resource: str | None = None

    @classmethod
    def deny(cls, reason: Reason, resource: str | None = None) -> Self:
        return cls(Decision.DENY, reason, resource)
