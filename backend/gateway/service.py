"""Traitement d'un appel : contrôler, décider, journaliser, puis seulement exécuter.

Tout échec d'un contrôle vaut refus. Aucune exception ne sort de ce module vers l'agent : l'ancien
protocole MCP du SDK lui renverrait son texte brut.
"""

import hashlib
import json
import logging
import time
from dataclasses import dataclass
from typing import Any
from uuid import UUID, uuid4

import anyio
from mcp.types import CallToolResult, TextContent, Tool

from backend.gateway.catalog import ApprovedTool, Catalog, canonical, fingerprint
from backend.gateway.events import ASSESSMENTS, EventType, SecurityEvent, safe_label
from backend.gateway.journal import Journal
from backend.gateway.limits import SlidingWindow
from backend.gateway.policy import AccessPolicy, Decision, Reason, Verdict
from backend.gateway.tokens import Identity
from backend.gateway.upstream import Upstream, UpstreamError, UpstreamTimeoutError

logger = logging.getLogger(__name__)

MAX_RESPONSE_LENGTH = 1_000_000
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
}
# Pour les autres motifs, l'agent n'apprend pas quelle règle l'a arrêté.
DEFAULT_MESSAGE = "Appel refusé par la politique de sécurité."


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

    # --- Liste des outils ---

    async def list_tools(self, caller: Caller) -> list[Tool]:
        """Définitions approuvées des outils que cet agent a le droit d'utiliser."""
        correlation_id = uuid4()
        try:
            base = await self._base_event(caller, correlation_id)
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
            base = await self._base_event(caller, correlation_id, name, arguments)
            verdict, details = await self._judge_call(caller, base, name, arguments)
            # Rien n'est exécuté tant que la décision n'est pas écrite durablement.
            await self._journal.record(base.with_fields(**self._verdict_fields(verdict)))
        except Exception:
            logger.exception("Appel refusé : contrôle impossible (%s)", correlation_id)
            return _refusal(Decision.DENY, UNAVAILABLE, correlation_id)
        if verdict.decision is not Decision.ALLOW:
            message = " ".join([_message(verdict), *details])
            return _refusal(verdict.decision, message, correlation_id)
        # Même si l'agent coupe la connexion, le résultat d'une exécution doit être journalisé.
        # La durée reste bornée par les délais de l'appel et de la base.
        with anyio.CancelScope(shield=True):
            result = await self._execute(base, verdict, name, arguments)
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

    async def _execute(
        self, base: SecurityEvent, verdict: Verdict, name: str, arguments: dict[str, Any]
    ) -> CallToolResult:
        started = time.perf_counter()
        length = 0
        try:
            raw = await self._upstream.call(name, arguments)
            length = _length(raw)
            response = _screen(raw, length, base.correlation_id)
            outcome = "tool_error" if raw.is_error else "success"
            if response is None:
                outcome = "withheld"
        except UpstreamTimeoutError:
            response, outcome = None, "timeout"
        except UpstreamError as exc:
            logger.warning("Exécution en échec : %s", exc)
            response, outcome = None, "upstream_error"
        event = base.following(
            EventType.TOOL_EXECUTION,
            **self._verdict_fields(verdict)
            | {
                "severity": "informational" if response is not None else "medium",
                "outcome": outcome,
                "response_length": length,
                "latency_ms": round((time.perf_counter() - started) * 1000, 1),
            },
        )
        try:
            await self._journal.record(event)
        except Exception:
            logger.exception("Résultat retenu : journal indisponible (%s)", base.correlation_id)
            return _refusal(
                Decision.ALLOW, "Résultat retenu : journal indisponible.", event.correlation_id
            )
        if response is None:
            text = "L'outil n'a pas fourni de réponse exploitable."
            return _refusal(Decision.ALLOW, text, event.correlation_id)
        return response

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

    async def _base_event(
        self,
        caller: Caller,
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
            session_id=await self._journal.session_for(caller.identity),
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


def _screen(result: CallToolResult, length: int, correlation_id: UUID) -> CallToolResult | None:
    """Reconstruit la réponse. ``None`` si elle est trop longue ou n'est pas que du texte.

    Images, sons et liens ne peuvent pas être inspectés : ils ne passent pas.
    """
    texts = [part for part in result.content if isinstance(part, TextContent)]
    if len(texts) != len(result.content) or length > MAX_RESPONSE_LENGTH:
        return None
    return CallToolResult(
        content=[TextContent(type="text", text=part.text) for part in texts],
        structured_content=result.structured_content,
        is_error=result.is_error,
        _meta=_meta(Decision.ALLOW, correlation_id),
    )
