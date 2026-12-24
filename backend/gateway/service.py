"""Traitement d'un appel : contrôler, décider, journaliser, exécuter, inspecter la réponse.

Tout échec d'un contrôle vaut refus. Aucune exception ne sort de ce module vers l'agent : l'ancien
protocole MCP du SDK lui renverrait son texte brut.
"""

import hashlib
import json
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from uuid import UUID, uuid4

import anyio
from mcp.types import CallToolResult, TextContent, Tool

from backend.core.verdicts import Decision, strictest
from backend.gateway.catalog import ApprovedTool, Catalog, canonical, fingerprint
from backend.gateway.events import (
    ASSESSMENTS,
    EventType,
    SecurityEvent,
    Severity,
    safe_label,
)
from backend.gateway.journal import Activity, Journal, Session
from backend.gateway.limits import SlidingWindow
from backend.gateway.policy import AccessPolicy, Reason, Verdict
from backend.gateway.tokens import Identity
from backend.gateway.upstream import Upstream, UpstreamError, UpstreamTimeoutError
from backend.security_engine import VERSION as ENGINE_VERSION
from backend.security_engine import risk
from backend.security_engine.engine import Assessment, Inspection, SecurityEngine
from backend.security_engine.findings import Call, Finding

logger = logging.getLogger(__name__)

# Au-delà, l'inspection prendrait trop de temps.
MAX_RESPONSE_LENGTH = 200_000
INSPECTION_TIMEOUT_SECONDS = 2.0
META_DECISION = "mcp-sentinel/decision"
META_CORRELATION = "mcp-sentinel/correlation-id"

UNAVAILABLE = "Appel refusé : contrôle de sécurité indisponible."
MESSAGES = {
    Reason.APPROVAL_REQUIRED: "Action non exécutée : elle exige l'approbation d'un humain.",
    Reason.QUOTA_EXCEEDED: "Appel refusé : trop de demandes en une minute.",
    Reason.INVALID_ARGUMENTS: "Appel refusé : arguments invalides.",
    Reason.POLICY_UNAVAILABLE: UNAVAILABLE,
    Reason.CATALOG_UNAVAILABLE: UNAVAILABLE,
    Reason.UPSTREAM_UNAVAILABLE: "Appel refusé : serveur d'outils indisponible.",
    Reason.DETECTION_UNAVAILABLE: UNAVAILABLE,
    Reason.RISK_REQUIRES_APPROVAL: "Action non exécutée : elle exige l'approbation d'un humain.",
}
# Pour les autres motifs, l'agent n'apprend pas quelle règle l'a arrêté.
DEFAULT_MESSAGE = "Appel refusé par la politique de sécurité."

# Refus imputables à l'agent. Une panne, un quota ou une faute de frappe n'en font pas partie.
VIOLATIONS = {
    Reason.UNKNOWN_AGENT,
    Reason.TOOL_NOT_IN_CATALOG,
    Reason.TOOL_NOT_PERMITTED,
    Reason.UNSAFE_RESOURCE_NAME,
    Reason.RESOURCE_NOT_PERMITTED,
    Reason.RISK_TOO_HIGH,
}


@dataclass(frozen=True, slots=True)
class Caller:
    identity: Identity
    source_address: str | None = None
    # Déclarés par le client, donc non fiables.
    declared_client: str | None = None
    client_trace_id: str | None = None


class ListingRefusedError(Exception):
    """La liste des outils ne peut pas être fournie. Le message est destiné à l'agent."""


class Gateway:
    def __init__(
        self,
        policy: AccessPolicy | None,
        catalog: Catalog | None,
        journal: Journal,
        upstream: Upstream,
        environment: str,
    ) -> None:
        self.policy = policy
        self.catalog = catalog
        self._journal = journal
        self._upstream = upstream
        self._environment = environment
        self._window = SlidingWindow()
        self._engine: SecurityEngine | None = None
        if policy is not None and catalog is not None:
            self._engine = SecurityEngine(policy.internal_domains, catalog.by_name)

    # --- Liste des outils ---

    async def list_tools(self, caller: Caller) -> list[Tool]:
        """Définitions approuvées des outils que cet agent a le droit d'utiliser."""
        correlation_id = uuid4()
        try:
            session = await self._journal.session_for(caller.identity)
            base = self._base_event(caller, session, correlation_id)
            verdict, tools = await self._judge_listing(caller, base)
            await self._journal.record(
                base.with_fields(**self._verdict_fields(verdict), outcome=str(len(tools)))
            )
        except Exception as exc:
            logger.exception("Liste refusée : contrôle impossible (%s)", correlation_id)
            raise ListingRefusedError(f"{UNAVAILABLE} Référence : {correlation_id}") from exc
        if verdict.decision is not Decision.ALLOW:
            raise ListingRefusedError(f"{_message(verdict)} Référence : {correlation_id}")
        return tools

    async def _judge_listing(
        self, caller: Caller, base: SecurityEvent
    ) -> tuple[Verdict, list[Tool]]:
        blocked = self._preconditions(caller, "list")
        if blocked is not None or self.policy is None or self.catalog is None:
            return blocked or Verdict.deny(Reason.POLICY_UNAVAILABLE), []
        try:
            quarantined = await self._quarantined_tools(self.catalog, base)
        except UpstreamError as exc:
            logger.warning("Serveur protégé indisponible : %s", exc)
            return Verdict.deny(Reason.UPSTREAM_UNAVAILABLE), []
        agent_id = caller.identity.agent_id
        return Verdict(Decision.ALLOW, Reason.PERMITTED), [
            tool.definition
            for name, tool in self.catalog.by_name.items()
            if self.policy.may_use(agent_id, name) and name not in quarantined
        ]

    # --- Appel d'un outil ---

    async def call_tool(
        self, caller: Caller, name: str, arguments: dict[str, Any]
    ) -> CallToolResult:
        correlation_id = uuid4()
        try:
            session = await self._journal.session_for(caller.identity)
            base = self._base_event(caller, session, correlation_id, name, arguments)
            verdict, details = await self._judge_call(caller, base, name, arguments)
            assessment = await self._assess(caller, session, name, arguments, verdict)
            verdict = _strictest(verdict, assessment)
            base = base.with_fields(
                **self._verdict_fields(verdict) | _risk_fields(verdict, assessment)
            )
            # Rien n'est exécuté tant que la décision n'est pas écrite durablement.
            await self._journal.record(base, _decision_activity(base, verdict))
        except Exception:
            logger.exception("Appel refusé : contrôle impossible (%s)", correlation_id)
            return _refusal(Decision.DENY, UNAVAILABLE, correlation_id)
        if verdict.decision is not Decision.ALLOW:
            message = " ".join([_message(verdict), *details])
            return _refusal(verdict.decision, message, correlation_id)
        # Même si l'agent coupe la connexion, le résultat d'une exécution doit être journalisé.
        # La durée reste bornée par les délais de l'appel et de la base.
        with anyio.CancelScope(shield=True):
            result = await self._execute(base, name, arguments)
        return result

    async def _judge_call(
        self, caller: Caller, base: SecurityEvent, name: str, arguments: dict[str, Any]
    ) -> tuple[Verdict, list[str]]:
        """Du contrôle le moins coûteux au plus coûteux ; le premier refus arrête tout."""
        blocked = self._preconditions(caller, "call")
        if blocked is not None or self.policy is None or self.catalog is None:
            return blocked or Verdict.deny(Reason.POLICY_UNAVAILABLE), []
        tool = self.catalog.by_name.get(name)
        if tool is None:
            return Verdict.deny(Reason.TOOL_NOT_IN_CATALOG), []
        if not self.policy.may_use(caller.identity.agent_id, name):
            return Verdict.deny(Reason.TOOL_NOT_PERMITTED), []
        errors = tool.argument_errors(arguments)
        if errors:
            return Verdict.deny(Reason.INVALID_ARGUMENTS), errors
        verdict = self.policy.decide(caller.identity.agent_id, name, arguments)
        if verdict.decision is Decision.DENY:
            return verdict, []
        try:
            if name in await self._quarantined_tools(self.catalog, base):
                return Verdict.deny(Reason.TOOL_QUARANTINED, verdict.resource), []
        except UpstreamError as exc:
            logger.warning("Serveur protégé indisponible : %s", exc)
            return Verdict.deny(Reason.UPSTREAM_UNAVAILABLE, verdict.resource), []
        return verdict, []

    # --- Moteur de sécurité ---

    async def _assess(
        self,
        caller: Caller,
        session: Session,
        name: str,
        arguments: dict[str, Any],
        verdict: Verdict,
    ) -> Assessment | None:
        """Examen de l'appel, même déjà refusé : une tentative est aussi un indice.

        ``None`` si l'examen est impossible ; l'appel est alors refusé.
        """
        if self.policy is None or self.catalog is None or self._engine is None:
            return None
        agent_id = caller.identity.agent_id
        tool = self.catalog.by_name.get(name)
        annotations = tool.definition.annotations if tool else None
        binding = self.policy.tools.get(name)
        refused = verdict.decision is Decision.DENY
        impersonated = (
            caller.declared_client in self.policy.agents and caller.declared_client != agent_id
        )
        fingerprint_of_call = (caller.identity.token_id, name, canonical(arguments))
        call = Call(
            agent_id=agent_id,
            tool=name,
            arguments=arguments,
            sensitivity=binding.sensitivity if binding else None,
            resource=verdict.resource,
            changes_state=annotations is None or annotations.read_only_hint is not True,
            refusal=verdict.reason.value if refused else None,
            reserved_to_other_role=verdict.reason
            in {Reason.TOOL_NOT_PERMITTED, Reason.RESOURCE_NOT_PERMITTED}
            and self.policy.is_reserved(agent_id, name, verdict.resource),
            impersonated_agent=caller.declared_client if impersonated else None,
            identical_calls=self._window.count(fingerprint_of_call),
            history=session.history,
            reference=session.reference,
        )
        engine = self._engine
        return await _within_time(lambda: engine.assess(call))

    async def _execute(
        self, base: SecurityEvent, name: str, arguments: dict[str, Any]
    ) -> CallToolResult:
        started = time.perf_counter()
        length = 0
        response: CallToolResult | None = None
        inspection: Inspection | None = None
        try:
            raw = await self._upstream.call(name, arguments)
            length = _length(raw)
            outcome = "tool_error" if raw.is_error else "success"
            texts = _texts(raw)
            if texts is None or length > MAX_RESPONSE_LENGTH:
                outcome = "withheld"
            else:
                inspection = await self._inspect(texts, raw.structured_content, base)
                if inspection is None:
                    outcome = "inspection_failed"
                else:
                    response = _rebuild(raw, inspection, base.correlation_id)
        except UpstreamTimeoutError:
            outcome = "timeout"
        except UpstreamError as exc:
            logger.warning("Exécution en échec : %s", exc)
            outcome = "upstream_error"
        findings = inspection.findings if inspection else ()
        score = min(100, (base.risk_score or 0) + risk.score(findings))
        severity = risk.severity(score) if response is not None else "medium"
        event = base.following(
            EventType.TOOL_EXECUTION,
            outcome=outcome,
            response_length=length,
            latency_ms=round((time.perf_counter() - started) * 1000, 1),
            **_detection_fields(findings, score) | {"severity": severity},
        )
        try:
            await self._journal.record(event, _execution_activity(event, response, inspection))
        except Exception:
            logger.exception("Résultat retenu : journal indisponible (%s)", base.correlation_id)
            return _refusal(
                Decision.ALLOW, "Résultat retenu : journal indisponible.", event.correlation_id
            )
        if response is None:
            text = "L'outil n'a pas fourni de réponse exploitable."
            return _refusal(Decision.ALLOW, text, event.correlation_id)
        return response

    async def _inspect(
        self, texts: list[str], structured: Any, base: SecurityEvent
    ) -> Inspection | None:
        if self._engine is None:
            return None
        engine = self._engine
        return await _within_time(
            lambda: engine.inspect(texts, structured, base.resource_sensitivity)
        )

    # --- Contrôles communs ---

    def _preconditions(self, caller: Caller, kind: str) -> Verdict | None:
        if self.policy is None:
            return Verdict.deny(Reason.POLICY_UNAVAILABLE)
        if self.catalog is None:
            return Verdict.deny(Reason.CATALOG_UNAVAILABLE)
        role = self.policy.role_of(caller.identity.agent_id)
        if role is None:
            return Verdict.deny(Reason.UNKNOWN_AGENT)
        if not self._window.accept((caller.identity.token_id, kind), role.requests_per_minute):
            return Verdict.deny(Reason.QUOTA_EXCEEDED)
        return None

    async def _quarantined_tools(self, catalog: Catalog, base: SecurityEvent) -> set[str]:
        """Compare les définitions actuelles au catalogue et isole tout outil modifié."""
        for tool in await self._upstream.definitions():
            approved = catalog.by_name.get(tool.name)
            observed_hash = fingerprint(tool)
            if approved is None or observed_hash == approved.fingerprint:
                continue
            assessment = ASSESSMENTS[Reason.TOOL_QUARANTINED]
            await self._journal.quarantine(
                approved.fingerprint,
                observed_hash,
                base.following(
                    EventType.TOOL_QUARANTINED,
                    tool_name=tool.name,
                    tool_definition_hash=approved.fingerprint,
                    observed_definition_hash=observed_hash,
                    severity=assessment.severity,
                    attack_type=assessment.attack_type,
                    args_hash=None,
                    args_shape=None,
                ),
            )
        return await self._journal.quarantined_tools(catalog.server)

    # --- Événements ---

    def _base_event(
        self,
        caller: Caller,
        session: Session,
        correlation_id: UUID,
        name: str | None = None,
        arguments: dict[str, Any] | None = None,
    ) -> SecurityEvent:
        tool: ApprovedTool | None = None
        if self.catalog is not None and name is not None:
            tool = self.catalog.by_name.get(name)
        binding = self.policy.tools.get(name) if self.policy and name else None
        return SecurityEvent(
            event_type=EventType.TOOLS_LISTED if name is None else EventType.TOOL_DECISION,
            environment=self._environment,
            correlation_id=correlation_id,
            agent_id=caller.identity.agent_id,
            token_id=caller.identity.token_id,
            session_id=session.session_id,
            declared_client=caller.declared_client,
            client_trace_id=caller.client_trace_id,
            source_address=caller.source_address,
            mcp_server=self.catalog.server if self.catalog else None,
            tool_name=safe_label(name),
            tool_definition_hash=tool.fingerprint if tool else None,
            resource_sensitivity=binding.sensitivity if binding else None,
            args_hash=None
            if arguments is None
            else hashlib.sha256(canonical(arguments)).hexdigest(),
            args_shape=tool.argument_shape(arguments) if tool and arguments is not None else None,
            decision_source="gateway_access_policy",
            policy_id=self.policy.policy_id if self.policy else None,
        )

    @staticmethod
    def _verdict_fields(verdict: Verdict) -> dict[str, Any]:
        assessment = ASSESSMENTS[verdict.reason]
        return {
            "decision": verdict.decision,
            "reason": verdict.reason.value,
            "resource": verdict.resource,
            "severity": assessment.severity,
            "attack_type": assessment.attack_type,
        }


def _message(verdict: Verdict) -> str:
    return MESSAGES.get(verdict.reason, DEFAULT_MESSAGE)


def _meta(decision: Decision, correlation_id: UUID) -> dict[str, Any]:
    return {META_DECISION: decision.value, META_CORRELATION: str(correlation_id)}


def _refusal(decision: Decision, message: str, correlation_id: UUID) -> CallToolResult:
    return CallToolResult(
        content=[TextContent(type="text", text=f"{message} Référence : {correlation_id}")],
        is_error=True,
        _meta=_meta(decision, correlation_id),
    )


def _length(result: CallToolResult) -> int:
    texts = sum(len(part.text) for part in result.content if isinstance(part, TextContent))
    structured = result.structured_content
    return texts + (0 if structured is None else len(json.dumps(structured, ensure_ascii=False)))


def _texts(result: CallToolResult) -> list[str] | None:
    """Textes de la réponse. ``None`` si elle contient autre chose.

    Images, sons et liens ne peuvent pas être inspectés : ils ne passent pas.
    """
    texts = [part.text for part in result.content if isinstance(part, TextContent)]
    return texts if len(texts) == len(result.content) else None


def _rebuild(raw: CallToolResult, inspection: Inspection, correlation_id: UUID) -> CallToolResult:
    """Réponse reconstruite à partir des seuls textes inspectés."""
    return CallToolResult(
        content=[TextContent(type="text", text=text) for text in inspection.texts],
        structured_content=inspection.structured,
        is_error=raw.is_error,
        _meta=_meta(Decision.ALLOW, correlation_id),
    )


async def _within_time[T](inspect: Callable[[], T]) -> T | None:
    """Résultat d'une inspection faite hors de la boucle principale, ou ``None`` si elle échoue."""
    try:
        with anyio.fail_after(INSPECTION_TIMEOUT_SECONDS):
            return await anyio.to_thread.run_sync(inspect, abandon_on_cancel=True)
    except Exception:
        logger.exception("Inspection impossible")
        return None


def _strictest(verdict: Verdict, assessment: Assessment | None) -> Verdict:
    """Le moteur peut durcir la décision du contrôle d'accès, jamais l'assouplir."""
    if assessment is None:
        if verdict.decision is Decision.DENY:
            return verdict
        return Verdict.deny(Reason.DETECTION_UNAVAILABLE, verdict.resource)
    decision = strictest(verdict.decision, assessment.decision)
    if decision is verdict.decision:
        return verdict
    reason = Reason.RISK_TOO_HIGH if decision is Decision.DENY else Reason.RISK_REQUIRES_APPROVAL
    return Verdict(decision, reason, verdict.resource)


_SEVERITIES: tuple[Severity, ...] = ("informational", "low", "medium", "high", "critical")


def _detection_fields(findings: tuple[Finding, ...], score: int) -> dict[str, Any]:
    fields: dict[str, Any] = {
        "engine_version": ENGINE_VERSION,
        "risk_score": score,
        "detections": [finding.as_dict() for finding in findings],
        "atlas_techniques": sorted({name for item in findings for name in item.rule.atlas}),
    }
    if findings:
        strongest = max(findings, key=lambda item: item.points)
        fields["attack_type"] = strongest.rule.attack_type
    return fields


def _risk_fields(verdict: Verdict, assessment: Assessment | None) -> dict[str, Any]:
    """Champs du moteur pour une décision. Le motif du contrôle d'accès garde la priorité."""
    if assessment is None:
        return {}
    known = ASSESSMENTS[verdict.reason]
    fields = _detection_fields(assessment.findings, assessment.risk_score)
    fields["severity"] = max(
        known.severity, risk.severity(assessment.risk_score), key=_SEVERITIES.index
    )
    if known.attack_type is not None:
        fields["attack_type"] = known.attack_type
    if verdict.reason in {Reason.RISK_TOO_HIGH, Reason.RISK_REQUIRES_APPROVAL}:
        fields["decision_source"] = "security_engine"
    return fields


def _decision_activity(event: SecurityEvent, verdict: Verdict) -> Activity:
    violation = verdict.decision is Decision.DENY and verdict.reason in VIOLATIONS
    return Activity(
        calls=1,
        violations=int(violation),
        risk_score=event.risk_score or 0,
        tool=event.tool_name if verdict.decision is Decision.ALLOW else None,
        refused_target=(event.resource or event.tool_name) if violation else None,
    )


def _execution_activity(
    event: SecurityEvent, response: CallToolResult | None, inspection: Inspection | None
) -> Activity:
    if response is None or inspection is None:
        return Activity(risk_score=event.risk_score or 0)
    sensitive = event.resource_sensitivity == "sensitive" and not response.is_error
    return Activity(
        response_chars=event.response_length or 0,
        risk_score=event.risk_score or 0,
        sensitive_resource=event.resource if sensitive else None,
        exposed=inspection.exposed,
    )
