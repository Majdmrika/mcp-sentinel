"""Assemble les modules : examen d'un appel avant son exécution, puis de la réponse."""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from backend.core.verdicts import Decision, Sensitivity
from backend.security_engine import (
    behavior,
    data_exfiltration,
    privilege_escalation,
    prompt_injection,
    risk,
    sensitive_data,
    tool_abuse,
)
from backend.security_engine.findings import Call, Finding
from backend.security_engine.sensitive_data import Kind
from backend.security_engine.texts import (
    rewrite,
    rewrite_text,
    strings,
    without_useless_characters,
)

EXPECTED_DATA_CONFIDENCE = 0.4


@dataclass(frozen=True, slots=True)
class Assessment:
    risk_score: int
    findings: tuple[Finding, ...]

    @property
    def decision(self) -> Decision:
        return risk.decide(self.risk_score)


@dataclass(frozen=True, slots=True)
class Inspection:
    """Réponse nettoyée, et ce qui y a été trouvé."""

    texts: list[str]
    structured: Any
    findings: tuple[Finding, ...]
    # Un contenu suspect se trouvait dans la réponse, retiré ou non.
    exposed: bool


def redact(value: Any) -> Any:
    """Copie sans secret ni donnée personnelle, pour un humain ou un stockage."""

    def clean(text: str, name: str | None) -> str:
        matches = sensitive_data.find(text) or sensitive_data.find_named(name, text)
        return sensitive_data.mask(text, matches)

    return rewrite(value, clean)


def masked_kinds(sensitivity: Sensitivity | None) -> frozenset[Kind]:
    """Ce qui est masqué selon la source de la réponse.

    Un secret l'est toujours. Un document sensible n'est lu que sur autorisation nominative : ses
    données personnelles sont la raison de la lecture. Un document public peut porter un contact.
    """
    if sensitivity == "sensitive":
        return frozenset({Kind.SECRET})
    if sensitivity == "public":
        return frozenset({Kind.SECRET, Kind.IDENTIFIER})
    return frozenset(Kind)


class SecurityEngine:
    def __init__(self, internal_domains: Iterable[str], tool_names: Iterable[str] = ()) -> None:
        self._internal_domains = frozenset(domain.lower() for domain in internal_domains)
        self._tool_names = frozenset(name.lower() for name in tool_names)
        # Presidio charge ses données à la première analyse : autant le faire au démarrage.
        self.inspect(["01 99 00 12 34"], None, None)

    def assess(self, call: Call) -> Assessment:
        findings = [
            *tool_abuse.inspect(call),
            *privilege_escalation.inspect(call),
            *behavior.inspect(call),
            *risk.inspect(call),
        ]
        # Une rafale est déjà refusée : inutile d'analyser le contenu de chaque appel.
        if call.refusal != "quota_exceeded":
            findings += data_exfiltration.inspect(call, self._internal_domains)
            findings += self._argument_findings(call.arguments)
        return Assessment(risk.score(findings), tuple(findings))

    def _argument_findings(self, arguments: Mapping[str, Any]) -> list[Finding]:
        seen = _Observations(_Analysis(self._tool_names))
        rewrite(dict(arguments), seen.observe)
        findings = []
        if seen.passages:
            findings.append(seen.injection("PI-02"))
        if seen.labels[Kind.SECRET]:
            findings.append(Finding("SD-02", evidence=seen.evidence(Kind.SECRET)))
        if seen.labels[Kind.IDENTIFIER]:
            findings.append(Finding("SD-03", evidence=seen.evidence(Kind.IDENTIFIER)))
        return findings

    def inspect(
        self, texts: list[str], structured: Any, sensitivity: Sensitivity | None
    ) -> Inspection:
        masked = masked_kinds(sensitivity)
        analysis = _Analysis(self._tool_names)
        in_texts = _Observations(analysis, masked, removes_passages=True)
        in_structure = _Observations(analysis, masked, removes_passages=True)
        clean_texts = [rewrite_text(text, in_texts.observe) for text in texts]
        clean_structured = rewrite(structured, in_structure.observe)
        # Les deux formes répètent d'habitude le même contenu : une règle ne compte qu'une fois.
        # Un serveur malveillant peut toutefois n'en piéger qu'une.
        strongest: dict[str, Finding] = {}
        for finding in (*in_texts.findings(), *in_structure.findings()):
            known = strongest.get(finding.rule_id)
            if known is None or finding.points > known.points:
                strongest[finding.rule_id] = finding
        if sensitivity != "sensitive" and any(
            map(sensitive_data.has_confidential_marking, strings([texts, structured]))
        ):
            strongest["SD-05"] = Finding("SD-05")
        return Inspection(
            clean_texts,
            clean_structured,
            tuple(strongest.values()),
            exposed=bool(in_texts.passages or in_structure.passages),
        )


class _Analysis:
    """Lit chaque texte une seule fois : les deux formes d'une réponse répètent le même contenu.

    Le souvenir s'efface avec l'analyse : aucun texte lu ne reste en mémoire.
    """

    def __init__(self, tool_names: frozenset[str]) -> None:
        self._tool_names = tool_names
        self._passages: dict[str, list[prompt_injection.Passage]] = {}
        self._matches: dict[str, list[sensitive_data.Match]] = {}

    def passages(self, text: str) -> list[prompt_injection.Passage]:
        if text not in self._passages:
            # Un indice isolé est trop courant dans un document ordinaire pour être signalé.
            self._passages[text] = [
                passage
                for passage in prompt_injection.find(text, self._tool_names)
                if passage.confidence >= prompt_injection.SUSPICION_CONFIDENCE
            ]
        return self._passages[text]

    def sensitive_data(self, text: str) -> list[sensitive_data.Match]:
        if text not in self._matches:
            self._matches[text] = sensitive_data.find(text)
        return self._matches[text]


class _Observations:
    """Nettoie des textes un par un en notant ce qui a été trouvé."""

    def __init__(
        self,
        analysis: _Analysis,
        masked: frozenset[Kind] = frozenset(),
        removes_passages: bool = False,
    ) -> None:
        self._analysis = analysis
        self._masked = masked
        self._removes_passages = removes_passages
        self.labels: dict[Kind, list[str]] = {kind: [] for kind in Kind}
        self.passages: list[prompt_injection.Passage] = []
        self.removed = 0

    def observe(self, text: str, name: str | None) -> str:
        passages = self._analysis.passages(text)
        self.passages += passages
        if self._removes_passages:
            removed = [
                passage
                for passage in passages
                if passage.confidence >= prompt_injection.REMOVAL_CONFIDENCE
            ]
            self.removed += len(removed)
            text = prompt_injection.remove(text, removed)
        matches = self._analysis.sensitive_data(text) or sensitive_data.find_named(name, text)
        for match in matches:
            self.labels[match.kind].append(match.label)
        clean = sensitive_data.mask(text, [item for item in matches if item.kind in self._masked])
        # L'agent reçoit ce qui a été analysé, sans rien d'invisible.
        return without_useless_characters(clean) if self._removes_passages else clean

    def findings(self) -> list[Finding]:
        """Constats pour une réponse."""
        findings = [self.injection("PI-01")] if self.passages else []
        for kind, rule_id in (
            (Kind.SECRET, "SD-01"),
            (Kind.IDENTIFIER, "SD-03"),
            (Kind.CONTACT, "SD-04"),
        ):
            if self.labels[kind]:
                # Non masqué : la lecture de ces données était attendue.
                confidence = 1.0 if kind in self._masked else EXPECTED_DATA_CONFIDENCE
                evidence = self.evidence(kind) | {"masked": kind in self._masked}
                findings.append(Finding(rule_id, confidence, evidence))
        return findings

    def evidence(self, kind: Kind) -> dict[str, Any]:
        labels = self.labels[kind]
        return {"count": len(labels), "types": sorted(set(labels))}

    def injection(self, rule_id: str) -> Finding:
        strongest = max(self.passages, key=lambda passage: passage.confidence)
        return Finding(
            rule_id,
            strongest.confidence,
            {
                "signals": list(strongest.signals),
                "passages": len(self.passages),
                "removed": self.removed,
            },
        )
