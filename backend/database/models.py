"""Tables de la passerelle."""

from datetime import datetime
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Identity,
    Index,
    Integer,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column

from backend.database.base import Base

Timestamp = DateTime(timezone=True)


class AgentToken(Base):
    """Jeton d'un agent. Seule son empreinte est conservée."""

    __tablename__ = "agent_tokens"

    token_id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    agent_id: Mapped[str] = mapped_column(String(64))
    label: Mapped[str] = mapped_column(String(64))
    audience: Mapped[str] = mapped_column(String(200))
    issued_at: Mapped[datetime] = mapped_column(Timestamp, server_default=func.now())
    expires_at: Mapped[datetime] = mapped_column(Timestamp)
    revoked_at: Mapped[datetime | None] = mapped_column(Timestamp)
    # Vide seulement pour un jeton antérieur à la migration 0004, donc refusé.
    user_id: Mapped[str | None] = mapped_column(String(64))


class AgentSession(Base):
    """Session attribuée par la passerelle ; l'agent ne la choisit pas."""

    __tablename__ = "agent_sessions"

    session_id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    token_id: Mapped[UUID] = mapped_column(ForeignKey(AgentToken.token_id), index=True)
    agent_id: Mapped[str] = mapped_column(String(64))
    started_at: Mapped[datetime] = mapped_column(Timestamp, server_default=func.now())
    last_seen_at: Mapped[datetime] = mapped_column(Timestamp, server_default=func.now())
    # Historique lu par le moteur de sécurité.
    calls: Mapped[int] = mapped_column(BigInteger, server_default="0")
    violations: Mapped[int] = mapped_column(BigInteger, server_default="0")
    response_chars: Mapped[int] = mapped_column(BigInteger, server_default="0")
    peak_risk: Mapped[int] = mapped_column(BigInteger, server_default="0")
    tools: Mapped[list[str]] = mapped_column(ARRAY(Text), server_default="{}")
    refused_targets: Mapped[list[str]] = mapped_column(ARRAY(Text), server_default="{}")
    sensitive_resources: Mapped[list[str]] = mapped_column(ARRAY(Text), server_default="{}")
    exposed_at: Mapped[datetime | None] = mapped_column(Timestamp)

    __table_args__ = (Index("ix_sentinel_agent_sessions_agent_id", "agent_id", "started_at"),)


class OutboxEvent(Base):
    """Journal des événements. Chacun attend son envoi vers Splunk, puis y reste 30 jours."""

    __tablename__ = "event_outbox"

    sequence: Mapped[int] = mapped_column(BigInteger, Identity(always=True), primary_key=True)
    event_id: Mapped[UUID] = mapped_column(unique=True)
    recorded_at: Mapped[datetime] = mapped_column(Timestamp, server_default=func.now())
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB)
    # Accusé de réception de Splunk, ou motif d'un refus définitif : jamais les deux.
    delivered_at: Mapped[datetime | None] = mapped_column(Timestamp)
    rejected_at: Mapped[datetime | None] = mapped_column(Timestamp)
    rejection: Mapped[str | None] = mapped_column(String(200))

    __table_args__ = (
        CheckConstraint(
            "num_nonnulls(delivered_at, rejected_at) <= 1 "
            "AND (rejected_at IS NULL) = (rejection IS NULL)",
            name="one_outcome",
        ),
        Index(
            "ix_sentinel_event_outbox_pending",
            "sequence",
            postgresql_where=text("delivered_at IS NULL AND rejected_at IS NULL"),
        ),
        Index(
            "ix_sentinel_event_outbox_heartbeats",
            "recorded_at",
            postgresql_where=text("payload ->> 'event_type' = 'mcp_heartbeat'"),
        ),
    )


class DeliveryStatus(Base):
    """État de l'envoi vers Splunk. Une seule ligne."""

    __tablename__ = "delivery_status"

    id: Mapped[int] = mapped_column(SmallInteger, primary_key=True, autoincrement=False)
    state: Mapped[str] = mapped_column(String(16))
    since: Mapped[datetime] = mapped_column(Timestamp)
    detail: Mapped[str | None] = mapped_column(String(200))
    last_delivery_at: Mapped[datetime | None] = mapped_column(Timestamp)

    __table_args__ = (
        CheckConstraint("id = 1", name="single_row"),
        CheckConstraint(
            "state IN ('stopped', 'delivering', 'retrying', 'suspended')", name="known_state"
        ),
    )


class SplunkAlert(Base):
    """Alerte levée par une règle SPL. ``alert_key`` désigne la même attaque à chaque lecture."""

    __tablename__ = "splunk_alerts"

    alert_id: Mapped[UUID] = mapped_column(primary_key=True)
    alert_key: Mapped[str] = mapped_column(String(400), unique=True)
    rule_id: Mapped[str] = mapped_column(String(7))
    rule_name: Mapped[str] = mapped_column(String(200))
    severity: Mapped[str] = mapped_column(String(16))
    evidence: Mapped[str] = mapped_column(Text)
    first_seen: Mapped[datetime] = mapped_column(Timestamp)
    last_seen: Mapped[datetime] = mapped_column(Timestamp, index=True)
    event_count: Mapped[int] = mapped_column(Integer)
    agents: Mapped[list[str]] = mapped_column(ARRAY(String(200)))
    users: Mapped[list[str]] = mapped_column(ARRAY(String(200)))
    servers: Mapped[list[str]] = mapped_column(ARRAY(String(200)))
    sessions: Mapped[list[UUID]] = mapped_column(ARRAY(Uuid))
    event_ids: Mapped[list[UUID]] = mapped_column(ARRAY(Uuid))
    atlas_techniques: Mapped[list[str]] = mapped_column(ARRAY(String(200)))
    attack_types: Mapped[list[str]] = mapped_column(ARRAY(String(200)))
    tools: Mapped[list[str]] = mapped_column(ARRAY(String(200)))
    resources: Mapped[list[str]] = mapped_column(ARRAY(String(200)))
    splunk_sid: Mapped[str] = mapped_column(String(200))
    received_at: Mapped[datetime] = mapped_column(Timestamp, server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(Timestamp, server_default=func.now())


class Incident(Base):
    """Ce qu'un humain traite : une ou plusieurs alertes sur le même agent ou le même serveur."""

    __tablename__ = "incidents"

    incident_id: Mapped[UUID] = mapped_column(primary_key=True)
    number: Mapped[int] = mapped_column(BigInteger, Identity(always=True), unique=True)
    title: Mapped[str] = mapped_column(String(450))
    subject: Mapped[str] = mapped_column(String(220), index=True)
    severity: Mapped[str] = mapped_column(String(16))
    # Choisie par un humain. Vide : elle suit la gravité.
    priority: Mapped[str | None] = mapped_column(String(2))
    status: Mapped[str] = mapped_column(String(16), server_default="new")
    assignee: Mapped[str | None] = mapped_column(String(64))
    playbook: Mapped[str | None] = mapped_column(String(60))
    # Nombre de gestes depuis l'ouverture : donne leur ordre, y compris dans Splunk.
    revision: Mapped[int] = mapped_column(Integer, server_default="1")
    opened_at: Mapped[datetime] = mapped_column(Timestamp, server_default=func.now())
    opened_by: Mapped[str] = mapped_column(String(64))
    last_alert_at: Mapped[datetime] = mapped_column(Timestamp)
    updated_at: Mapped[datetime] = mapped_column(Timestamp, server_default=func.now())
    verdict: Mapped[str | None] = mapped_column(String(16))
    summary: Mapped[str | None] = mapped_column(Text)
    closed_at: Mapped[datetime | None] = mapped_column(Timestamp)
    closed_by: Mapped[str | None] = mapped_column(String(64))

    __table_args__ = (
        CheckConstraint("status IN ('new', 'in_progress', 'closed')", name="known_status"),
        CheckConstraint("priority IN ('P1', 'P2', 'P3', 'P4')", name="known_priority"),
        CheckConstraint(
            "verdict IN ('confirmed', 'false_positive', 'exercise', 'inconclusive')",
            name="known_verdict",
        ),
        # Un incident clos dit toujours pourquoi, par qui et quand.
        CheckConstraint(
            "num_nonnulls(verdict, summary, closed_at, closed_by) "
            "= CASE WHEN status = 'closed' THEN 4 ELSE 0 END",
            name="closed_with_reason",
        ),
    )


class IncidentAlert(Base):
    """Alertes d'un incident. Une attaque qui reprend après la clôture en rejoint un second."""

    __tablename__ = "incident_alerts"

    incident_id: Mapped[UUID] = mapped_column(ForeignKey(Incident.incident_id), primary_key=True)
    alert_id: Mapped[UUID] = mapped_column(
        ForeignKey(SplunkAlert.alert_id), primary_key=True, index=True
    )
    linked_at: Mapped[datetime] = mapped_column(Timestamp, server_default=func.now())


class IncidentEntry(Base):
    """Historique d'un incident : un geste par ligne, jamais modifié."""

    __tablename__ = "incident_entries"

    incident_id: Mapped[UUID] = mapped_column(ForeignKey(Incident.incident_id), primary_key=True)
    revision: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    recorded_at: Mapped[datetime] = mapped_column(Timestamp, server_default=func.now())
    action: Mapped[str] = mapped_column(String(16))
    author: Mapped[str] = mapped_column(String(64))
    text: Mapped[str] = mapped_column(Text)
    alert_id: Mapped[UUID | None] = mapped_column(ForeignKey(SplunkAlert.alert_id))


class WorkflowRun(Base):
    """Scénario automatique déjà joué pour un incident. Il ne l'est qu'une fois."""

    __tablename__ = "workflow_runs"

    incident_id: Mapped[UUID] = mapped_column(ForeignKey(Incident.incident_id), primary_key=True)
    workflow: Mapped[str] = mapped_column(String(60), primary_key=True)
    status: Mapped[str] = mapped_column(String(16))
    finished_at: Mapped[datetime] = mapped_column(Timestamp, server_default=func.now())

    __table_args__ = (
        CheckConstraint("status IN ('completed', 'failed')", name="known_run_status"),
    )


class ResponseAction(Base):
    """Réponse proposée par l'automatisation. Rien n'est fait avant l'accord d'un humain."""

    __tablename__ = "response_actions"

    response_id: Mapped[UUID] = mapped_column(primary_key=True)
    number: Mapped[int] = mapped_column(BigInteger, Identity(always=True), unique=True)
    incident_id: Mapped[UUID] = mapped_column(ForeignKey(Incident.incident_id))
    workflow: Mapped[str] = mapped_column(String(60))
    kind: Mapped[str] = mapped_column(String(32))
    target: Mapped[str] = mapped_column(String(200))
    reason: Mapped[str] = mapped_column(String(300))
    proposed_at: Mapped[datetime] = mapped_column(Timestamp, server_default=func.now())
    decision: Mapped[str | None] = mapped_column(String(16))
    decided_at: Mapped[datetime | None] = mapped_column(Timestamp)
    decided_by: Mapped[str | None] = mapped_column(String(64))
    decision_reason: Mapped[str | None] = mapped_column(Text)
    outcome: Mapped[str | None] = mapped_column(String(200))

    __table_args__ = (
        UniqueConstraint("incident_id", "kind", "target", name="uq_response_actions_once"),
        CheckConstraint("kind IN ('revoke_tokens')", name="known_kind"),
        CheckConstraint("decision IN ('approved', 'refused')", name="known_response_decision"),
        CheckConstraint(
            "num_nonnulls(decision, decided_at, decided_by, decision_reason) IN (0, 4)",
            name="complete_response_decision",
        ),
        # Une réponse exécutée est toujours une réponse approuvée, et inversement.
        CheckConstraint(
            "(decision IS NOT DISTINCT FROM 'approved') = (outcome IS NOT NULL)",
            name="executed_if_approved",
        ),
    )


class Notification(Base):
    """Message à l'analyste, jusqu'à ce que quelqu'un l'ait lu."""

    __tablename__ = "notifications"

    notification_id: Mapped[int] = mapped_column(
        BigInteger, Identity(always=True), primary_key=True
    )
    incident_id: Mapped[UUID] = mapped_column(ForeignKey(Incident.incident_id))
    severity: Mapped[str] = mapped_column(String(16))
    message: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(Timestamp, server_default=func.now())
    read_at: Mapped[datetime | None] = mapped_column(Timestamp)
    read_by: Mapped[str | None] = mapped_column(String(64))

    __table_args__ = (
        CheckConstraint("(read_at IS NULL) = (read_by IS NULL)", name="complete_reading"),
        Index(
            "ix_sentinel_notifications_unread",
            "notification_id",
            postgresql_where=text("read_at IS NULL"),
        ),
    )


class ConsoleUser(Base):
    """Compte de la console, créé par la commande d'administration."""

    __tablename__ = "console_users"

    user_id: Mapped[UUID] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    role: Mapped[str] = mapped_column(String(16))
    password_hash: Mapped[str] = mapped_column(String(200))
    created_at: Mapped[datetime] = mapped_column(Timestamp, server_default=func.now())
    created_by: Mapped[str] = mapped_column(String(64))
    disabled_at: Mapped[datetime | None] = mapped_column(Timestamp)

    __table_args__ = (
        CheckConstraint("name ~ '^[a-z][a-z0-9._-]{1,63}$'", name="plain_name"),
        CheckConstraint("role IN ('viewer', 'analyst', 'admin')", name="known_role"),
    )


class ConsoleSession(Base):
    """Session ouverte dans la console. Seule l'empreinte de son jeton est conservée."""

    __tablename__ = "console_sessions"

    session_id: Mapped[UUID] = mapped_column(primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    user_id: Mapped[UUID] = mapped_column(ForeignKey(ConsoleUser.user_id), index=True)
    created_at: Mapped[datetime] = mapped_column(Timestamp, server_default=func.now())
    last_seen_at: Mapped[datetime] = mapped_column(Timestamp, server_default=func.now())
    expires_at: Mapped[datetime] = mapped_column(Timestamp)


class ToolQuarantine(Base):
    """Outil dont la définition a changé après approbation. Seul un humain peut la lever."""

    __tablename__ = "tool_quarantines"

    quarantine_id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    server: Mapped[str] = mapped_column(String(64))
    tool: Mapped[str] = mapped_column(String(64))
    approved_hash: Mapped[str] = mapped_column(String(64))
    observed_hash: Mapped[str] = mapped_column(String(64))
    quarantined_at: Mapped[datetime] = mapped_column(Timestamp, server_default=func.now())
    released_at: Mapped[datetime | None] = mapped_column(Timestamp)
    released_by: Mapped[str | None] = mapped_column(String(64))
    release_reason: Mapped[str | None] = mapped_column(String(200))

    __table_args__ = (
        Index(
            "uq_tool_quarantines_active",
            "server",
            "tool",
            unique=True,
            postgresql_where=text("released_at IS NULL"),
        ),
    )


class Approval(Base):
    """Demande d'accord humain pour un appel précis. L'accord sert une seule fois."""

    __tablename__ = "approvals"

    approval_id: Mapped[UUID] = mapped_column(primary_key=True)
    correlation_id: Mapped[UUID]
    agent_id: Mapped[str] = mapped_column(String(64))
    user_id: Mapped[str] = mapped_column(String(64))
    tool: Mapped[str] = mapped_column(String(64))
    args_hash: Mapped[str] = mapped_column(String(64))
    tool_definition_hash: Mapped[str] = mapped_column(String(64))
    policy_hash: Mapped[str] = mapped_column(String(64))
    resource: Mapped[str | None] = mapped_column(String(300))
    reason: Mapped[str] = mapped_column(String(64))
    risk_score: Mapped[int] = mapped_column(Integer)
    details: Mapped[dict[str, Any]] = mapped_column(JSONB)
    requested_at: Mapped[datetime] = mapped_column(Timestamp, server_default=func.now())
    expires_at: Mapped[datetime] = mapped_column(Timestamp)
    decision: Mapped[str | None] = mapped_column(String(16))
    decided_at: Mapped[datetime | None] = mapped_column(Timestamp)
    decided_by: Mapped[str | None] = mapped_column(String(64))
    decision_reason: Mapped[str | None] = mapped_column(String(200))
    used_at: Mapped[datetime | None] = mapped_column(Timestamp)

    __table_args__ = (
        CheckConstraint("decision IN ('granted', 'refused')", name="known_decision"),
        CheckConstraint(
            "num_nonnulls(decision, decided_at, decided_by, decision_reason) IN (0, 4)",
            name="complete_decision",
        ),
        CheckConstraint(
            "used_at IS NULL OR decision IS NOT DISTINCT FROM 'granted'", name="used_once_granted"
        ),
        Index("ix_sentinel_approvals_agent_id", "agent_id", "expires_at"),
    )


class PolicyApproval(Base):
    """Version des règles d'OPA relue et approuvée par un humain. La dernière fait foi."""

    __tablename__ = "policy_approvals"

    sequence: Mapped[int] = mapped_column(BigInteger, Identity(always=True), primary_key=True)
    policy_hash: Mapped[str] = mapped_column(String(64))
    content: Mapped[dict[str, str]] = mapped_column(JSONB)
    approved_at: Mapped[datetime] = mapped_column(Timestamp, server_default=func.now())
    approved_by: Mapped[str] = mapped_column(String(64))
    reason: Mapped[str] = mapped_column(String(200))
