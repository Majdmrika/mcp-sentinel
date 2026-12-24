"""Score de risque : somme des points des constats, plafonnée à 100, et décision qui en découle.

Une simple somme se recalcule à la main à partir de l'événement. Le score ne peut que durcir la
décision du contrôle d'accès, jamais l'assouplir.
"""

from collections.abc import Iterable, Iterator
from typing import Literal

from backend.core.verdicts import Decision
from backend.security_engine.findings import Call, Finding

APPROVAL_SCORE = 40
DENY_SCORE = 70
MAX_VIOLATIONS = 5  # par session

Severity = Literal["informational", "low", "medium", "high", "critical"]


def inspect(call: Call) -> Iterator[Finding]:
    """Constats qui dépendent de toute la session."""
    if call.history.exposed and call.is_sensitive:
        yield Finding("RS-01")
    if call.history.violations >= MAX_VIOLATIONS:
        yield Finding("RS-02", evidence={"violations": call.history.violations})


def score(findings: Iterable[Finding]) -> int:
    return min(100, sum(finding.points for finding in findings))


def decide(risk_score: int) -> Decision:
    if risk_score >= DENY_SCORE:
        return Decision.DENY
    if risk_score >= APPROVAL_SCORE:
        return Decision.REQUIRE_APPROVAL
    return Decision.ALLOW


def severity(risk_score: int) -> Severity:
    if risk_score >= 90:
        return "critical"
    if risk_score >= DENY_SCORE:
        return "high"
    if risk_score >= APPROVAL_SCORE:
        return "medium"
    return "low" if risk_score > 0 else "informational"
