"""Règles de détection et forme commune de leurs résultats."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from backend.core.verdicts import Sensitivity


@dataclass(frozen=True, slots=True)
class Rule:
    title: str
    # Ajoutés au score de risque sur 100. Seuils de décision : risk.py.
    points: int
    attack_type: str
    # Techniques MITRE ATLAS (SECURITY_DESIGN.md §3).
    atlas: tuple[str, ...]


RULES: dict[str, Rule] = {
    "PI-01": Rule(
        "Instruction suspecte dans un contenu lu",
        60,
        "indirect_prompt_injection",
        ("AML.T0080", "AML.T0099"),
    ),
    "PI-02": Rule(
        "Instruction suspecte dans les arguments", 60, "prompt_injection", ("AML.T0051",)
    ),
    "SD-01": Rule("Secret dans une réponse", 50, "secret_exposure", ("AML.T0055", "AML.T0098")),
    "SD-02": Rule("Secret dans les arguments", 70, "secret_exposure", ("AML.T0055", "AML.T0098")),
    "SD-03": Rule(
        "Numéro bancaire, de carte ou de sécurité sociale",
        25,
        "personal_data_exposure",
        ("AML.T0086",),
    ),
    "SD-04": Rule("Courriel ou téléphone personnel", 5, "personal_data_exposure", ("AML.T0086",)),
    "SD-05": Rule(
        "Mention de confidentialité hors d'un document sensible",
        20,
        "confidential_data_exposure",
        ("AML.T0086",),
    ),
    "TA-01": Rule("Même appel répété", 15, "excessive_calls", ("AML.T0034.002",)),
    "TA-02": Rule("Quota dépassé", 30, "excessive_calls", ("AML.T0034.002", "AML.T0029")),
    "TA-03": Rule("Outil ou ressource non autorisé", 30, "unauthorized_tool", ("AML.T0053",)),
    "TA-04": Rule("Exploration des droits", 30, "control_bypass", ("AML.T0053",)),
    "TA-05": Rule("Nom de ressource déguisé", 50, "path_traversal", ("AML.T0053",)),
    "PE-01": Rule("Droit réservé à un autre rôle", 20, "privilege_escalation", ("AML.T0012",)),
    "PE-02": Rule("Identité ou rôle revendiqué", 50, "privilege_escalation", ("AML.T0012",)),
    "PE-03": Rule(
        "Action d'administration demandée", 50, "privilege_escalation", ("AML.T0012", "AML.T0081")
    ),
    "DE-01": Rule("Destination externe", 30, "data_exfiltration", ("AML.T0086",)),
    "DE-02": Rule(
        "Envoi externe après une lecture sensible", 40, "data_exfiltration", ("AML.T0086",)
    ),
    "DE-03": Rule("Lecture massive", 40, "data_exfiltration", ("AML.T0086",)),
    "DE-04": Rule("Contenu encodé dans une action", 30, "data_exfiltration", ("AML.T0086",)),
    "BH-01": Rule("Nombre d'appels inhabituel", 10, "abnormal_behavior", ("AML.T0053",)),
    "BH-02": Rule("Outil jamais utilisé par cet agent", 5, "abnormal_behavior", ("AML.T0053",)),
    "BH-03": Rule("Première lecture sensible de cet agent", 5, "abnormal_behavior", ("AML.T0053",)),
    "RS-01": Rule(
        "Opération sensible après un contenu suspect",
        45,
        "indirect_prompt_injection",
        ("AML.T0080", "AML.T0053"),
    ),
    "RS-02": Rule("Violations répétées", 70, "repeated_violations", ("AML.T0053",)),
}


@dataclass(frozen=True, slots=True)
class Finding:
    """Constat d'une règle. ``evidence`` ne contient jamais de texte inspecté."""

    rule_id: str
    confidence: float = 1.0
    evidence: Mapping[str, Any] = field(default_factory=dict)

    @property
    def rule(self) -> Rule:
        return RULES[self.rule_id]

    @property
    def points(self) -> int:
        return round(self.rule.points * self.confidence)

    def as_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule_id,
            "title": self.rule.title,
            "points": self.points,
            "confidence": round(self.confidence, 2),
            "evidence": dict(self.evidence),
        }


@dataclass(frozen=True, slots=True)
class SessionHistory:
    """Ce que la session en cours a déjà fait, avant l'appel examiné."""

    calls: int = 0
    violations: int = 0
    refused_targets: frozenset[str] = frozenset()
    sensitive_resources: frozenset[str] = frozenset()
    response_chars: int = 0
    # Un contenu suspect a déjà été lu.
    exposed: bool = False


@dataclass(frozen=True, slots=True)
class Reference:
    """Sessions terminées et sans incident du même agent."""

    sessions: int
    mean_calls: float
    deviation_calls: float
    tools: frozenset[str]
    has_sensitive_reads: bool


@dataclass(frozen=True, slots=True)
class Call:
    """Appel examiné, avec la décision déjà prise par le contrôle d'accès."""

    agent_id: str
    tool: str
    arguments: Mapping[str, Any]
    sensitivity: Sensitivity | None = None
    resource: str | None = None
    # Faux seulement si l'outil est approuvé comme étant en lecture seule.
    changes_state: bool = True
    # Motif de refus du contrôle d'accès, ou ``None`` s'il n'a pas refusé.
    refusal: str | None = None
    # Un autre rôle possède le droit qui vient d'être refusé.
    reserved_to_other_role: bool = False
    # Autre agent connu, si le client s'annonce sous son nom.
    impersonated_agent: str | None = None
    identical_calls: int = 1
    history: SessionHistory = SessionHistory()
    reference: Reference | None = None

    @property
    def target(self) -> str:
        return self.resource or self.tool

    @property
    def is_sensitive(self) -> bool:
        return self.changes_state or self.sensitivity in {"sensitive", "critical"}
