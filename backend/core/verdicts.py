"""Vocabulaire commun au contrôle d'accès, au moteur de sécurité et aux événements."""

from enum import StrEnum
from typing import Literal

Sensitivity = Literal["public", "internal", "sensitive", "critical"]


class Decision(StrEnum):
    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"


_STRICTNESS = {Decision.ALLOW: 0, Decision.REQUIRE_APPROVAL: 1, Decision.DENY: 2}


def strictest(first: Decision, second: Decision) -> Decision:
    return max(first, second, key=_STRICTNESS.__getitem__)
