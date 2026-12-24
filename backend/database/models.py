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
    String,
    Text,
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
    """Journal des événements, en attente d'envoi vers Splunk (Phase 6)."""

    __tablename__ = "event_outbox"

    sequence: Mapped[int] = mapped_column(BigInteger, Identity(always=True), primary_key=True)
    event_id: Mapped[UUID] = mapped_column(unique=True)
    recorded_at: Mapped[datetime] = mapped_column(Timestamp, server_default=func.now())
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB)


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
