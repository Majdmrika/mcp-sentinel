"""Traitement d'un appel : contrôler, décider, journaliser, exécuter, inspecter la réponse.

Tout échec d'un contrôle vaut refus. Aucune exception ne sort de ce module vers l'agent : l'ancien
protocole MCP du SDK lui renverrait son texte brut.
"""

import hashlib
import json
import logging
import time
from collections.abc import Iterable, Set
from dataclasses import dataclass
from typing import Any
from uuid import UUID, uuid4

import anyio
from mcp.types import CallToolResult, TextContent, Tool

from backend.core.verdicts import Decision, Reason, Verdict, strictest
from backend.gateway import approvals
from backend.gateway.catalog import ApprovedTool, Catalog, canonical, fingerprint
from backend.gateway.events import (
    ASSESSMENTS,
    EventType,
    SecurityEvent,
    Severity,
    safe_label,
)
from backend.gateway.inventory import Inventory, Reading, UnsafeNameError
from backend.gateway.journal import Activity, Journal, Session
from backend.gateway.limits import SlidingWindow
from backend.gateway.tokens import Identity
from backend.gateway.turns import Turns
from backend.gateway.upstream import Upstream, UpstreamError, UpstreamTimeoutError
from backend.policy_engine import opa
from backend.policy_engine.opa import Consultation, PolicyEngine, PolicyUnavailableError, Question
from backend.security_engine import VERSION as ENGINE_VERSION
from backend.security_engine import risk
from backend.security_engine.engine import Assessment, Inspection, SecurityEngine, redact
from backend.security_engine.findings import Call, Finding

logger = logging.getLogger(__name__)

# Au-delà, l'inspection prendrait trop de temps.
MAX_RESPONSE_LENGTH = 200_000
MAX_RESULTS = 200  # par recherche
META_DECISION = "mcp-sentinel/decision"
META_CORRELATION = "mcp-sentinel/correlation-id"
META_APPROVAL = "mcp-sentinel/approval-id"
# Un humain ne relit pas davantage.
MAX_SHOWN_ARGUMENTS = 5_000
MAX_SHOWN_TOOLS = 50

UNAVAILABLE = "Appel refusé : contrôle de sécurité indisponible."
MESSAGES = {
    Reason.APPROVAL_REQUIRED: "Action non exécutée : elle exige l'approbation d'un humain.",
    Reason.QUOTA_EXCEEDED: "Appel refusé : trop de demandes en une minute.",
    Reason.INVALID_ARGUMENTS: "Appel refusé : arguments invalides.",
    Reason.POLICY_UNAVAILABLE: UNAVAILABLE,
    Reason.POLICY_NOT_APPROVED: UNAVAILABLE,
    Reason.CATALOG_UNAVAILABLE: UNAVAILABLE,
    Reason.UPSTREAM_UNAVAILABLE: "Appel refusé : serveur d'outils indisponible.",
    Reason.DETECTION_UNAVAILABLE: UNAVAILABLE,
    Reason.RISK_REQUIRES_APPROVAL: "Action non exécutée : elle exige l'approbation d'un humain.",
    Reason.REFUSED_BY_HUMAN: "Appel refusé : un humain a refusé cette action.",
    Reason.TOO_MANY_APPROVALS: "Appel refusé : trop de demandes attendent déjà un humain.",
}
# Pour les autres motifs, l'agent n'apprend pas quelle règle l'a arrêté.
DEFAULT_MESSAGE = "Appel refusé par la politique de sécurité."

# Refus imputables à l'agent. Une panne, un quota ou une faute de frappe n'en font pas partie.
VIOLATIONS = {
    Reason.UNKNOWN_AGENT,
    Reason.UNKNOWN_USER,
    Reason.USER_NOT_PERMITTED,
    Reason.FORBIDDEN_OPERATION,
    Reason.CLEARANCE_TOO_LOW,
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


@dataclass(frozen=True, slots=True)
class Judgement:
    """Résultat du contrôle d'accès, avant l'avis du moteur de sécurité."""

    verdict: Verdict
    # Erreurs dans les arguments, que l'agent peut corriger.
    details: tuple[str, ...] = ()
    # Réponse d'OPA. Absente s'il n'a pas répondu.
    policy: Consultation | None = None


@dataclass(frozen=True, slots=True)
class Sorting:
    """Résultats d'une recherche, triés selon les droits de l'agent. ``kept`` : positions gardées.

    ``None`` dans ``kept`` : la réponse ne vient pas d'une recherche, elle est rendue entière.
    """

    kept: tuple[int, ...] | None = None
    returned: Set[str] = frozenset()
    withheld: Set[str] = frozenset()
    sensitive: Set[str] = frozenset()


class ListingRefusedError(Exception):
    """La liste des outils ne peut pas être fournie. Le message est destiné à l'agent."""


class Gateway:
    def __init__(
        self,
        policy_engine: PolicyEngine,
        inventory: Inventory | None,
        catalog: Catalog | None,
        journal: Journal,
        upstream: Upstream,
        environment: str,
    ) -> None:
        self.inventory = inventory
        self.catalog = catalog
        self._policy_engine = policy_engine
        self._reported_changes: set[tuple[str, str | None]] = set()
        # Empreinte du dernier écart signalé entre le serveur et le catalogue. None : aucun écart.
        self._list_change: str | None = None
        self._journal = journal
        self._upstream = upstream
        self._environment = environment
        self._window = SlidingWindow()
        self._turns = Turns()
        self._engine: SecurityEngine | None = None
        if inventory is not None and catalog is not None:
            self._engine = SecurityEngine(inventory.internal_domains, catalog.by_name)

    # --- Liste des outils ---

    async def list_tools(self, caller: Caller) -> list[Tool]:
        """Définitions approuvées des outils que cet agent a le droit d'utiliser."""
        correlation_id = uuid4()
        try:
            session = await self._journal.session_for(caller.identity)
            base = self._base_event(caller, session, correlation_id)
            judgement, tools = await self._judge_listing(caller, base)
            verdict = judgement.verdict
            await self._journal.record(
                base.with_fields(**_verdict_fields(judgement, verdict), outcome=str(len(tools)))
            )
        except Exception as exc:
            logger.exception("Liste refusée : contrôle impossible (%s)", correlation_id)
            raise ListingRefusedError(f"{UNAVAILABLE} Référence : {correlation_id}") from exc
        if verdict.decision is not Decision.ALLOW:
            raise ListingRefusedError(f"{_message(verdict)} Référence : {correlation_id}")
        return tools

    async def _judge_listing(
        self, caller: Caller, base: SecurityEvent
    ) -> tuple[Judgement, list[Tool]]:
        if self.inventory is None or self.catalog is None:
            return Judgement(Verdict.deny(Reason.CATALOG_UNAVAILABLE)), []
        refusal, policy = await self._consult(caller, "list", base)
        if refusal is not None or policy is None:
            return Judgement(refusal or Verdict.deny(Reason.POLICY_UNAVAILABLE), policy=policy), []
        try:
            quarantined = await self._quarantined_tools(self.catalog, base)
        except UpstreamError as exc:
            logger.warning("Serveur protégé indisponible : %s", exc)
            return Judgement(Verdict.deny(Reason.UPSTREAM_UNAVAILABLE), policy=policy), []
        return Judgement(Verdict(Decision.ALLOW, Reason.PERMITTED), policy=policy), [
            tool.definition
            for name, tool in self.catalog.by_name.items()
            if name in policy.access.tools and name not in quarantined
        ]

    # --- Appel d'un outil ---

    async def call_tool(
        self, caller: Caller, name: str, arguments: dict[str, Any]
    ) -> CallToolResult:
        correlation_id = uuid4()
        try:
            session = await self._journal.session_for(caller.identity)
            base = self._base_event(caller, session, correlation_id, name, arguments)
            judgement = await self._judge_call(caller, base, name, arguments)
            assessment = await self._assess(caller, session, name, arguments, judgement)
            verdict = _strictest(judgement.verdict, assessment)
            base = base.with_fields(
                **_verdict_fields(judgement, verdict) | _risk_fields(verdict, assessment)
            )
            if verdict.decision is Decision.REQUIRE_APPROVAL:
                outcome = await self._seek_approval(base, judgement, arguments)
                verdict = _after_approval(verdict, outcome)
                base = base.with_fields(
                    **_verdict_fields(judgement, verdict) | _risk_fields(verdict, assessment),
                    approval_id=outcome.approval_id,
                    operator=outcome.decided_by,
                )
            # Rien n'est exécuté tant que la décision n'est pas écrite durablement.
            await self._journal.record(base, _decision_activity(base, verdict))
        except Exception:
            logger.exception("Appel refusé : contrôle impossible (%s)", correlation_id)
            return _refusal(Decision.DENY, UNAVAILABLE, correlation_id)
        if verdict.decision is not Decision.ALLOW:
            message = " ".join([_message(verdict), *judgement.details])
            return _refusal(verdict.decision, message, correlation_id, base.approval_id)
        # Même si l'agent coupe la connexion, le résultat d'une exécution doit être journalisé.
        # La durée reste bornée par les délais de l'appel et de la base.
        with anyio.CancelScope(shield=True):
            result = await self._execute(caller, session, judgement, base, name, arguments)
        return result

    async def _judge_call(
        self, caller: Caller, base: SecurityEvent, name: str, arguments: dict[str, Any]
    ) -> Judgement:
        """Le premier refus arrête tout. OPA décide ; la passerelle vérifie ce qu'il ne voit pas."""
        if self.inventory is None or self.catalog is None:
            return Judgement(Verdict.deny(Reason.CATALOG_UNAVAILABLE))
        tool = self.catalog.by_name.get(name)
        binding = self.inventory.tools.get(name)
        question: Question | None = None
        refused_name: Reason | None = None
        if tool is not None and binding is not None:
            resource: str | None = None
            try:
                resource = binding.resolve(arguments)
            except UnsafeNameError:
                refused_name = Reason.UNSAFE_RESOURCE_NAME
            except ValueError:
                refused_name = Reason.INVALID_RESOURCE_NAME
            question = Question(name, binding.operation, binding.sensitivity, resource)
        refusal, policy = await self._consult(caller, "call", base, question)
        if refusal is not None or policy is None:
            return Judgement(refusal or Verdict.deny(Reason.POLICY_UNAVAILABLE), policy=policy)
        if tool is None or question is None or policy.answer is None:
            return Judgement(Verdict.deny(Reason.TOOL_NOT_IN_CATALOG), policy=policy)
        verdict = Verdict(policy.answer.decision, policy.answer.reason, question.resource)
        if verdict.reason is not Reason.TOOL_NOT_PERMITTED:
            # Sans droit sur l'outil, un agent n'a pas à savoir si ses arguments sont corrects.
            errors = tool.argument_errors(arguments)
            if errors:
                verdict = Verdict.deny(Reason.INVALID_ARGUMENTS)
                return Judgement(verdict, tuple(errors), policy)
            if refused_name is not None:
                verdict = Verdict.deny(refused_name)
        if verdict.decision is Decision.DENY:
            return Judgement(verdict, policy=policy)
        try:
            if name in await self._quarantined_tools(self.catalog, base):
                verdict = Verdict.deny(Reason.TOOL_QUARANTINED, verdict.resource)
        except UpstreamError as exc:
            logger.warning("Serveur protégé indisponible : %s", exc)
            verdict = Verdict.deny(Reason.UPSTREAM_UNAVAILABLE, verdict.resource)
        return Judgement(verdict, policy=policy)

    async def _seek_approval(
        self, base: SecurityEvent, judgement: Judgement, arguments: dict[str, Any]
    ) -> approvals.Outcome:
        """Utilise l'accord d'un humain s'il existe, sinon le demande."""
        shown = await self._turns.run(
            str(base.agent_id),
            lambda: json.dumps(redact(arguments), ensure_ascii=False, indent=2),
        )
        if shown is None or judgement.policy is None:
            raise RuntimeError("demande d'approbation impossible à présenter")
        return await self._journal.seek_approval(
            approvals.Demand(
                correlation_id=base.correlation_id,
                agent_id=str(base.agent_id),
                user_id=str(base.user_id),
                tool=str(base.tool_name),
                args_hash=str(base.args_hash),
                tool_definition_hash=str(base.tool_definition_hash),
                policy_hash=judgement.policy.rules.fingerprint,
                resource=base.resource,
                reason=str(base.reason),
                risk_score=base.risk_score or 0,
                details={
                    "arguments": shown[:MAX_SHOWN_ARGUMENTS],
                    "arguments_length": len(shown),
                    "detections": base.detections or [],
                },
            ),
            base.following(EventType.APPROVAL_REQUESTED),
        )

    # --- Moteur de sécurité ---

    async def _assess(
        self,
        caller: Caller,
        session: Session,
        name: str,
        arguments: dict[str, Any],
        judgement: Judgement,
        requested: bool = True,
    ) -> Assessment | None:
        """Examen de l'appel, même déjà refusé : une tentative est aussi un indice.

        ``None`` si l'examen est impossible ; l'appel est alors refusé. ``requested`` est faux pour
        une lecture que l'agent n'a pas demandée, mais qu'une recherche lui offrirait.
        """
        if self.inventory is None or self.catalog is None or self._engine is None:
            return None
        verdict, policy = judgement.verdict, judgement.policy
        agent_id = caller.identity.agent_id
        tool = self.catalog.by_name.get(name)
        annotations = tool.definition.annotations if tool else None
        binding = self.inventory.tools.get(name)
        refused = verdict.decision is Decision.DENY
        impersonated = (
            policy is not None
            and caller.declared_client in policy.rules.rights.agents
            and caller.declared_client != agent_id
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
            and policy is not None
            and policy.answer is not None
            and policy.answer.reserved,
            impersonated_agent=caller.declared_client if impersonated else None,
            identical_calls=self._window.count(fingerprint_of_call) if requested else 0,
            history=session.history,
            reference=session.reference,
        )
        engine = self._engine
        return await self._turns.run(agent_id, lambda: engine.assess(call))

    async def _execute(
        self,
        caller: Caller,
        session: Session,
        judgement: Judgement,
        base: SecurityEvent,
        name: str,
        arguments: dict[str, Any],
    ) -> CallToolResult:
        started = time.perf_counter()
        length = 0
        response: CallToolResult | None = None
        inspection: Inspection | None = None
        sorting: Sorting | None = None
        try:
            raw = await self._upstream.call(name, arguments)
            length = _length(raw)
            outcome = "tool_error" if raw.is_error else "success"
            texts = _texts(raw)
            if texts is None or length > MAX_RESPONSE_LENGTH:
                outcome = "withheld"
            else:
                sorting = await self._sort_results(caller, session, judgement, name, raw)
                # Tout est inspecté, même ce qui sera retiré : c'est aussi un indice.
                inspection = await self._inspect(texts, raw.structured_content, base)
                if inspection is None:
                    outcome = "inspection_failed"
                elif sorting is None:
                    outcome = "withheld"
                else:
                    response = _rebuild(raw, inspection, sorting, base.correlation_id)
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
            **_detection_fields(findings, score)
            | {"severity": severity}
            | _sorting_fields(sorting),
        )
        try:
            activity = _execution_activity(event, response, inspection, sorting)
            await self._journal.record(event, activity)
        except Exception:
            logger.exception("Résultat retenu : journal indisponible (%s)", base.correlation_id)
            return _refusal(
                Decision.ALLOW, "Résultat retenu : journal indisponible.", event.correlation_id
            )
        if response is None:
            text = "L'outil n'a pas fourni de réponse exploitable."
            return _refusal(Decision.ALLOW, text, event.correlation_id)
        return response

    async def _sort_results(
        self,
        caller: Caller,
        session: Session,
        judgement: Judgement,
        name: str,
        raw: CallToolResult,
    ) -> Sorting | None:
        """Sépare les résultats d'une recherche selon ce que l'agent pourrait lire lui-même.

        ``None`` si le tri est impossible : rien n'est alors rendu.
        """
        binding = self.inventory.tools.get(name) if self.inventory else None
        if self.inventory is None or binding is None or binding.results is None or raw.is_error:
            return Sorting() if binding is not None else None
        structured = raw.structured_content
        if not isinstance(structured, dict) or list(structured) != ["result"]:
            return None
        found = structured["result"]
        if not isinstance(found, list) or len(found) > MAX_RESULTS:
            return None
        allowed: dict[str, bool] = {}
        kept: list[int] = []
        sensitive: set[str] = set()
        withheld: set[str] = set()
        for index, item in enumerate(found):
            reading = self.inventory.reading_of(binding.results, item)
            if reading is None:
                withheld.add("[document non identifié]")
                continue
            if reading.resource not in allowed:
                try:
                    allowed[reading.resource] = await self._may_read(
                        caller, session, judgement, reading
                    )
                except PolicyUnavailableError as exc:
                    logger.error("Résultats retenus, aucune décision d'OPA : %s", exc)
                    return None
            if not allowed[reading.resource]:
                withheld.add(reading.resource)
                continue
            kept.append(index)
            if reading.binding.sensitivity == "sensitive":
                sensitive.add(reading.resource)
        returned = {resource for resource, answer in allowed.items() if answer}
        return Sorting(tuple(kept), returned, withheld, sensitive)

    async def _may_read(
        self, caller: Caller, session: Session, judgement: Judgement, reading: Reading
    ) -> bool:
        """L'agent obtiendrait-il ce document en le demandant, sans l'accord d'un humain ?"""
        identity, binding = caller.identity, reading.binding
        question = Question(reading.tool, binding.operation, binding.sensitivity, reading.resource)
        policy = await self._policy_engine.consult(identity.agent_id, identity.user_id, question)
        if (
            policy.answer is None
            or policy.access.reason is not Reason.PERMITTED
            or judgement.policy is None
            # Mêmes règles, déjà approuvées, que pour la recherche elle-même.
            or policy.rules.fingerprint != judgement.policy.rules.fingerprint
        ):
            return False
        verdict = Verdict(policy.answer.decision, policy.answer.reason, reading.resource)
        if verdict.decision is not Decision.ALLOW:
            return False
        read = Judgement(verdict, policy=policy)
        assessment = await self._assess(
            caller, session, reading.tool, reading.arguments, read, requested=False
        )
        return _strictest(verdict, assessment).decision is Decision.ALLOW

    async def _inspect(
        self, texts: list[str], structured: Any, base: SecurityEvent
    ) -> Inspection | None:
        if self._engine is None:
            return None
        engine = self._engine
        return await self._turns.run(
            str(base.agent_id),
            lambda: engine.inspect(texts, structured, base.resource_sensitivity),
        )

    # --- Contrôles communs ---

    async def _consult(
        self, caller: Caller, kind: str, base: SecurityEvent, question: Question | None = None
    ) -> tuple[Verdict | None, Consultation | None]:
        """Interroge OPA. Refus si ses règles sont inutilisables ou n'ouvrent aucun accès."""
        identity = caller.identity
        try:
            policy = await self._policy_engine.consult(
                identity.agent_id, identity.user_id, question
            )
        except PolicyUnavailableError as exc:
            logger.error("Aucune décision d'OPA, appel refusé : %s", exc)
            return Verdict.deny(Reason.POLICY_UNAVAILABLE), None
        approved = await self._journal.approved_policy_hash()
        if policy.rules.fingerprint != approved:
            await self._report_change(base, policy.rules, approved)
            return Verdict.deny(Reason.POLICY_NOT_APPROVED), policy
        if policy.access.reason is not Reason.PERMITTED:
            return Verdict.deny(policy.access.reason), policy
        if not self._window.accept((identity.token_id, kind), policy.access.requests_per_minute):
            return Verdict.deny(Reason.QUOTA_EXCEEDED), policy
        return None, policy

    async def _report_change(
        self, base: SecurityEvent, rules: opa.Rules, approved: str | None
    ) -> None:
        """Signale une fois des règles qu'aucun humain n'a approuvées."""
        change = (rules.fingerprint, approved)
        if change in self._reported_changes:
            return
        await self._journal.record(
            base.following(
                EventType.POLICY_CHANGED,
                # Avant la toute première approbation, il n'y a rien à trahir.
                severity="medium" if approved is None else "critical",
                attack_type=None if approved is None else "policy_tampering",
                reason=Reason.POLICY_NOT_APPROVED.value,
                policy_id=rules.policy_id,
                policy_hash=rules.fingerprint,
                approved_policy_hash=approved,
                args_hash=None,
                args_shape=None,
            )
        )
        self._reported_changes.add(change)

    async def _quarantined_tools(self, catalog: Catalog, base: SecurityEvent) -> set[str]:
        """Compare les définitions actuelles au catalogue et isole tout outil modifié."""
        announced = await self._upstream.definitions()
        await self._report_list(catalog, announced, base)
        for tool in announced:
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

    async def _report_list(
        self, catalog: Catalog, announced: list[Tool], base: SecurityEvent
    ) -> None:
        """Signale une fois chaque écart de la liste d'outils, puis le retour à la normale.

        Un outil ajouté reste interdit, car seul le catalogue approuvé compte. Mais son apparition
        dit que le serveur a changé sans qu'on l'ait demandé.
        """
        added = {
            tool.name: fingerprint(tool) for tool in announced if tool.name not in catalog.by_name
        }
        removed = catalog.by_name.keys() - {tool.name for tool in announced}
        change = None
        if added or removed:
            content = {"added": added, "removed": sorted(removed)}
            change = hashlib.sha256(canonical(content)).hexdigest()
        if change == self._list_change:
            return
        # Noté avant l'écriture : deux appels simultanés ne signalent pas deux fois le même écart.
        previous, self._list_change = self._list_change, change
        assessment = ASSESSMENTS[Reason.TOOL_QUARANTINED]
        try:
            await self._journal.record(
                base.following(
                    EventType.TOOL_LIST_CHANGED,
                    reason="tool_list_changed" if change else "tool_list_restored",
                    severity=assessment.severity if change else "informational",
                    attack_type=assessment.attack_type if change else None,
                    observed_definition_hash=change,
                    tools_added=_shown(added),
                    tools_removed=_shown(removed),
                    tool_name=None,
                    tool_definition_hash=None,
                    resource_sensitivity=None,
                    args_hash=None,
                    args_shape=None,
                )
            )
        except BaseException:
            self._list_change = previous
            raise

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
        binding = self.inventory.tools.get(name) if self.inventory and name else None
        return SecurityEvent(
            event_type=EventType.TOOLS_LISTED if name is None else EventType.TOOL_DECISION,
            environment=self._environment,
            correlation_id=correlation_id,
            agent_id=caller.identity.agent_id,
            user_id=caller.identity.user_id,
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
        )


def _shown(names: Iterable[str]) -> list[str] | None:
    """Noms choisis par le serveur, donc non fiables : forme sûre, et nombre limité."""
    return sorted({str(safe_label(name)) for name in names})[:MAX_SHOWN_TOOLS] or None


def _source(reason: Reason) -> str:
    """Contrôle à l'origine d'une décision."""
    if reason in opa.REFUSALS | {Reason.PERMITTED, Reason.APPROVAL_REQUIRED}:
        return "opa"
    if reason in {
        Reason.RISK_TOO_HIGH,
        Reason.RISK_REQUIRES_APPROVAL,
        Reason.DETECTION_UNAVAILABLE,
    }:
        return "security_engine"
    if reason in {Reason.APPROVED_BY_HUMAN, Reason.REFUSED_BY_HUMAN}:
        return "human"
    return "gateway_controls"


def _verdict_fields(judgement: Judgement, verdict: Verdict) -> dict[str, Any]:
    assessment = ASSESSMENTS[verdict.reason]
    return {
        "decision": verdict.decision,
        "decision_source": _source(verdict.reason),
        "policy_id": judgement.policy.rules.policy_id if judgement.policy else None,
        "reason": verdict.reason.value,
        "resource": verdict.resource,
        "severity": assessment.severity,
        "attack_type": assessment.attack_type,
    }


def _after_approval(verdict: Verdict, outcome: approvals.Outcome) -> Verdict:
    match outcome.answer:
        case approvals.Answer.GRANTED:
            return Verdict(Decision.ALLOW, Reason.APPROVED_BY_HUMAN, verdict.resource)
        case approvals.Answer.REFUSED:
            return Verdict.deny(Reason.REFUSED_BY_HUMAN, verdict.resource)
        case approvals.Answer.TOO_MANY:
            return Verdict.deny(Reason.TOO_MANY_APPROVALS, verdict.resource)
        case approvals.Answer.PENDING:
            return verdict


def _message(verdict: Verdict) -> str:
    return MESSAGES.get(verdict.reason, DEFAULT_MESSAGE)


def _meta(decision: Decision, correlation_id: UUID) -> dict[str, Any]:
    return {META_DECISION: decision.value, META_CORRELATION: str(correlation_id)}


def _refusal(
    decision: Decision, message: str, correlation_id: UUID, approval_id: UUID | None = None
) -> CallToolResult:
    meta = _meta(decision, correlation_id)
    if decision is Decision.REQUIRE_APPROVAL and approval_id is not None:
        meta[META_APPROVAL] = str(approval_id)
        minutes = approvals.REQUEST_LIFETIME.seconds // 60
        message += (
            f" Demande {approval_id}, valable {minutes} minutes. Une fois l'accord donné, refaire"
            " exactement le même appel."
        )
    return CallToolResult(
        content=[TextContent(type="text", text=f"{message} Référence : {correlation_id}")],
        is_error=True,
        _meta=meta,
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


def _rebuild(
    raw: CallToolResult, inspection: Inspection, sorting: Sorting, correlation_id: UUID
) -> CallToolResult:
    """Réponse reconstruite à partir des seuls contenus inspectés et autorisés."""
    texts, structured = inspection.texts, inspection.structured
    if sorting.kept is not None:
        # Les textes répètent les résultats sans dire lequel : ils sont réécrits d'après eux.
        results = [structured["result"][index] for index in sorting.kept]
        structured = {"result": results}
        texts = [json.dumps(item, ensure_ascii=False, indent=2) for item in results]
    return CallToolResult(
        content=[TextContent(type="text", text=text) for text in texts],
        structured_content=structured,
        is_error=raw.is_error,
        _meta=_meta(Decision.ALLOW, correlation_id),
    )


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


def _sorting_fields(sorting: Sorting | None) -> dict[str, Any]:
    if sorting is None or sorting.kept is None:
        return {}
    fields: dict[str, Any] = {
        "returned_resources": sorted(sorting.returned),
        "withheld_resources": sorted(sorting.withheld),
    }
    # Un extrait d'un document sensible compte comme sa lecture.
    return fields | ({"resource_sensitivity": "sensitive"} if sorting.sensitive else {})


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
    event: SecurityEvent,
    response: CallToolResult | None,
    inspection: Inspection | None,
    sorting: Sorting | None,
) -> Activity:
    if response is None or inspection is None:
        return Activity(risk_score=event.risk_score or 0)
    read = set(sorting.sensitive) if sorting else set()
    if event.resource_sensitivity == "sensitive" and event.resource and not response.is_error:
        read.add(event.resource)
    return Activity(
        response_chars=event.response_length or 0,
        risk_score=event.risk_score or 0,
        sensitive_resources=frozenset(read),
        exposed=inspection.exposed,
    )
