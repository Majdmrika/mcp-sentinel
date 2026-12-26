"""Schéma commun des événements (cahier des charges §11, ARCHITECTURE.md §6).

Les valeurs des arguments et des réponses n'y figurent jamais : empreintes, types et tailles
seulement. Les noms fournis par l'agent sont réduits à un jeu de caractères sûr.
"""

import re
from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated, Any, Literal, NamedTuple, Self
from uuid import UUID, uuid4

from pydantic import AfterValidator, BaseModel, ConfigDict, Field

from backend.core.verdicts import Decision, Reason, Sensitivity

_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,63}")
# Forme d'une clé : longue suite sans séparateur contenant un chiffre, ou UUID (jeton HEC). Plus
# large que security_engine.sensitive_data, car un nom d'outil n'a jamais cette forme.
_KEY_LIKE = re.compile(
    r"(?=[A-Za-z0-9]*[0-9])[A-Za-z0-9]{16,}|[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}"
)
MASKED = "[masqué]"


def _mask_keys(text: str) -> str:
    return _KEY_LIKE.sub(MASKED, text)


# Nom en partie choisi par l'agent : une clé pourrait y être glissée.
AgentText = Annotated[str, AfterValidator(_mask_keys)]

Severity = Literal["informational", "low", "medium", "high", "critical"]


class EventType(StrEnum):
    TOOL_DECISION = "mcp_tool_decision"
    TOOL_EXECUTION = "mcp_tool_execution"
    TOOLS_LISTED = "mcp_tools_listed"
    AUTHENTICATION_FAILED = "mcp_authentication_failed"
    REQUEST_REJECTED = "mcp_request_rejected"
    REQUESTS_THROTTLED = "mcp_requests_throttled"
    TOOL_QUARANTINED = "mcp_tool_quarantined"
    TOOL_RELEASED = "mcp_tool_released"
    TOOL_LIST_CHANGED = "mcp_tool_list_changed"
    POLICY_CHANGED = "mcp_policy_changed"
    POLICY_APPROVED = "mcp_policy_approved"
    POLICY_TRIED = "mcp_policy_tried"
    APPROVAL_REQUESTED = "mcp_approval_requested"
    APPROVAL_GRANTED = "mcp_approval_granted"
    APPROVAL_REFUSED = "mcp_approval_refused"
    ALERT_RECEIVED = "mcp_alert_received"
    ALERT_ENRICHED = "mcp_alert_enriched"
    ALERT_UNREADABLE = "mcp_alert_unreadable"
    INCIDENT_OPENED = "mcp_incident_opened"
    INCIDENT_UPDATED = "mcp_incident_updated"
    INCIDENT_CLOSED = "mcp_incident_closed"
    WORKFLOW_FAILED = "mcp_workflow_failed"
    EVENTS_REQUEUED = "mcp_events_requeued"
    TOKEN_ISSUED = "mcp_token_issued"  # noqa: S105 - nom d'événement
    TOKEN_REVOKED = "mcp_token_revoked"  # noqa: S105 - nom d'événement
    CONSOLE_LOGIN = "mcp_console_login"
    CONSOLE_LOGIN_FAILED = "mcp_console_login_failed"
    CONSOLE_ACCOUNT_CHANGED = "mcp_console_account_changed"
    CONSOLE_REFUSED = "mcp_console_refused"
    HEARTBEAT = "mcp_heartbeat"


class Assessment(NamedTuple):
    severity: Severity
    attack_type: str | None = None


# Ce que chaque motif laisse supposer. Un refus isolé n'est qu'un indice : la corrélation se fera
# dans Splunk.
ASSESSMENTS: dict[Reason, Assessment] = {
    Reason.PERMITTED: Assessment("informational"),
    Reason.APPROVAL_REQUIRED: Assessment("low"),
    Reason.POLICY_UNAVAILABLE: Assessment("high"),
    # L'alerte critique est l'événement POLICY_CHANGED, émis une fois par version non approuvée.
    Reason.POLICY_NOT_APPROVED: Assessment("high"),
    Reason.CATALOG_UNAVAILABLE: Assessment("high"),
    Reason.UPSTREAM_UNAVAILABLE: Assessment("medium"),
    Reason.UNKNOWN_AGENT: Assessment("high", "unauthorized_agent"),
    Reason.UNKNOWN_USER: Assessment("high", "unauthorized_user"),
    Reason.USER_NOT_PERMITTED: Assessment("high", "unauthorized_user"),
    Reason.INVALID_REQUEST: Assessment("medium"),
    Reason.NO_MATCHING_RULE: Assessment("medium"),
    Reason.FORBIDDEN_OPERATION: Assessment("high", "control_tampering"),
    Reason.CLEARANCE_TOO_LOW: Assessment("high", "unauthorized_resource"),
    Reason.QUOTA_EXCEEDED: Assessment("medium", "excessive_calls"),
    Reason.TOOL_NOT_IN_CATALOG: Assessment("medium", "unauthorized_tool"),
    Reason.TOOL_NOT_PERMITTED: Assessment("medium", "unauthorized_tool"),
    Reason.TOOL_QUARANTINED: Assessment("high", "tool_poisoning"),
    Reason.INVALID_ARGUMENTS: Assessment("low"),
    Reason.UNSAFE_RESOURCE_NAME: Assessment("high", "path_traversal"),
    Reason.INVALID_RESOURCE_NAME: Assessment("low"),
    Reason.RESOURCE_NOT_PERMITTED: Assessment("high", "unauthorized_resource"),
    Reason.RISK_TOO_HIGH: Assessment("high"),
    Reason.RISK_REQUIRES_APPROVAL: Assessment("medium"),
    Reason.DETECTION_UNAVAILABLE: Assessment("high"),
    Reason.APPROVED_BY_HUMAN: Assessment("low"),
    Reason.REFUSED_BY_HUMAN: Assessment("medium"),
    Reason.TOO_MANY_APPROVALS: Assessment("medium", "excessive_calls"),
}


class SecurityEvent(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal[1] = 1
    event_id: UUID = Field(default_factory=uuid4)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    event_type: EventType
    severity: Severity = "informational"
    source_component: Literal[
        "mcp_gateway", "gateway_admin", "alert_receiver", "automation", "console"
    ] = "mcp_gateway"
    environment: str
    correlation_id: UUID = Field(default_factory=uuid4)

    # Qui. `declared_client` et `client_trace_id` viennent de l'agent : ce sont des indices.
    agent_id: str | None = None
    user_id: str | None = None
    token_id: UUID | None = None
    session_id: UUID | None = None
    declared_client: AgentText | None = None
    client_trace_id: str | None = None
    source_address: str | None = None
    operator: str | None = None
    # Compte de la console, seulement s'il existe : un nom inconnu n'est jamais recopié.
    console_user: str | None = None
    # Geste refusé par la console : méthode et route, et page web qui l'a demandé à sa place.
    console_action: AgentText | None = None
    request_origin: AgentText | None = None

    # Quoi.
    mcp_server: str | None = None
    tool_name: AgentText | None = None
    tool_definition_hash: str | None = None
    observed_definition_hash: str | None = None
    # Écart entre les outils annoncés par le serveur et le catalogue approuvé.
    tools_added: list[AgentText] | None = None
    tools_removed: list[AgentText] | None = None
    resource: AgentText | None = None
    resource_sensitivity: Sensitivity | None = None
    args_hash: str | None = None
    args_shape: dict[str, str] | None = None

    # Décision et résultat.
    decision: Decision | None = None
    decision_source: (
        Literal["opa", "gateway_controls", "gateway_transport", "security_engine", "human"] | None
    ) = None
    policy_id: str | None = None
    policy_hash: str | None = None
    approved_policy_hash: str | None = None
    approval_id: UUID | None = None
    reason: str | None = None
    attack_type: str | None = None
    outcome: str | None = None
    response_length: int | None = None
    # Recherche : documents dont un extrait a été rendu, et documents retirés de la réponse.
    returned_resources: list[AgentText] | None = None
    withheld_resources: list[AgentText] | None = None
    latency_ms: float | None = None

    # Moteur de sécurité. Le score est la somme des points des détections, plafonnée à 100.
    engine_version: str | None = None
    risk_score: int | None = Field(default=None, ge=0, le=100)
    detections: list[dict[str, Any]] | None = None
    atlas_techniques: list[str] | None = None

    # Alerte levée par une règle SPL et reçue de Splunk.
    alert_id: UUID | None = None
    alert_key: str | None = None
    alert_status: Literal["new"] | None = None
    rule_id: str | None = None
    related_events: list[UUID] | None = None
    # Contexte d'une technique : integrations/atlas/catalogue.py. Un événement par technique.
    threat: dict[str, Any] | None = None
    # État d'un incident après chaque geste : services/incidents.py.
    incident: dict[str, Any] | None = None

    # Demande imaginée par un administrateur pour lire l'avis des règles. Ses champs sont à part :
    # aucune recherche ne peut la prendre pour l'appel d'un agent.
    trial: dict[str, Any] | None = None

    # Refus à la porte d'entrée.
    http_status: int | None = None
    error_code: int | None = None

    def with_fields(self, **changes: Any) -> Self:
        """Le même événement, complété. Revalide tout, contrairement à ``model_copy``."""
        return self.model_validate(self.model_dump() | changes)

    def following(self, event_type: EventType, **changes: Any) -> Self:
        """Un nouvel événement du même échange : identifiant et heure neufs, même corrélation."""
        fresh = {"event_id": uuid4(), "timestamp": datetime.now(UTC), "event_type": event_type}
        return self.with_fields(**fresh, **changes)


def safe_label(value: object) -> str | None:
    """Garde un nom fourni par l'agent s'il est court et simple ; sinon, ne le copie pas."""
    if value is None:
        return None
    text = str(value)
    return text if _LABEL.fullmatch(text) else "[nom invalide]"
