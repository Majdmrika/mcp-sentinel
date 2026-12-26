"""Forme donnée aux événements pour Splunk : index, sourcetype et enveloppe HEC.

Un événement va dans un seul index, pour que les totaux restent justes. Chaque constat d'un
détecteur devient en plus un événement distinct dans ``mcp_detection``, relié au premier.
"""

import json
from collections.abc import Iterator, Mapping
from datetime import datetime
from typing import Any
from uuid import UUID, uuid5

from backend.gateway.events import EventType
from backend.security_engine import risk
from backend.security_engine.findings import RULES

HOST = "mcp-sentinel"

GATEWAY_INDEX = "mcp_gateway"
DETECTION_INDEX = "mcp_detection"
AUDIT_INDEX = "mcp_audit"
INCIDENTS_INDEX = "mcp_incidents"
THREAT_INDEX = "mcp_threat_intel"
INDEXES = (
    GATEWAY_INDEX,
    "mcp_security",
    DETECTION_INDEX,
    AUDIT_INDEX,
    INCIDENTS_INDEX,
    THREAT_INDEX,
)

# Le sourcetype dit de quoi parle l'événement.
AGENT_ACTIVITY = frozenset(
    {EventType.TOOL_DECISION, EventType.TOOL_EXECUTION, EventType.TOOLS_LISTED}
)
ADMINISTRATION = frozenset(
    {
        EventType.POLICY_APPROVED,
        EventType.POLICY_TRIED,
        EventType.APPROVAL_REQUESTED,
        EventType.APPROVAL_GRANTED,
        EventType.APPROVAL_REFUSED,
        EventType.TOOL_RELEASED,
        EventType.EVENTS_REQUEUED,
        EventType.TOKEN_ISSUED,
        EventType.TOKEN_REVOKED,
        EventType.CONSOLE_LOGIN,
        EventType.CONSOLE_LOGIN_FAILED,
        EventType.CONSOLE_ACCOUNT_CHANGED,
        EventType.CONSOLE_REFUSED,
    }
)
INCIDENTS = frozenset(
    {
        EventType.ALERT_RECEIVED,
        EventType.ALERT_UNREADABLE,
        EventType.INCIDENT_OPENED,
        EventType.INCIDENT_UPDATED,
        EventType.INCIDENT_CLOSED,
        EventType.WORKFLOW_FAILED,
    }
)
ROUTINE = frozenset({"informational", "low"})

# Champs de l'appel répétés sur chaque constat, pour le lire sans recherche croisée.
CONTEXT = (
    "environment",
    "correlation_id",
    "agent_id",
    "user_id",
    "session_id",
    "mcp_server",
    "tool_name",
    "resource",
    "resource_sensitivity",
    "decision",
)


def _sourcetype(event_type: str) -> str:
    if event_type in AGENT_ACTIVITY:
        return "mcp:agent"
    if event_type in ADMINISTRATION or event_type == EventType.POLICY_CHANGED:
        return "mcp:policy"
    if event_type in INCIDENTS:
        return "mcp:incident"
    if event_type == EventType.ALERT_ENRICHED:
        return "mcp:threat"
    return "mcp:gateway"


def _index(payload: Mapping[str, Any], security_index: str) -> str:
    """Administration, activité ordinaire, ou événement de sécurité dans tous les autres cas."""
    if payload["event_type"] in ADMINISTRATION:
        return AUDIT_INDEX
    if payload["event_type"] in INCIDENTS:
        return INCIDENTS_INDEX
    if payload["event_type"] == EventType.ALERT_ENRICHED:
        return THREAT_INDEX
    if payload["severity"] in ROUTINE and payload.get("decision", "allow") == "allow":
        return GATEWAY_INDEX
    return security_index


def _detections(payload: Mapping[str, Any]) -> Iterator[dict[str, Any]]:
    parent = UUID(payload["event_id"])
    for position, finding in enumerate(payload.get("detections") or ()):
        rule = RULES.get(finding["rule"])
        yield {
            "schema_version": payload["schema_version"],
            # Toujours le même pour un même constat : un second envoi se repère comme un doublon.
            "event_id": str(uuid5(parent, f"{position}:{finding['rule']}")),
            "parent_event_id": payload["event_id"],
            "timestamp": payload["timestamp"],
            "event_type": "mcp_detection",
            "severity": risk.severity(finding["points"]),
            "source_component": "security_engine",
            "parent_event_type": payload["event_type"],
            **{name: payload[name] for name in CONTEXT if name in payload},
            "detection": finding,
            "attack_type": rule.attack_type if rule else None,
            "atlas_techniques": list(rule.atlas) if rule else [],
        }


def to_hec(payload: Mapping[str, Any], *, security_index: str, source: str) -> bytes:
    """Enveloppes HEC d'un événement du journal et de ses constats, une par ligne."""

    def envelope(event: Mapping[str, Any], index: str, sourcetype: str) -> str:
        time = datetime.fromisoformat(event["timestamp"]).timestamp()
        return json.dumps(
            {
                "time": round(time, 6),
                "host": HOST,
                "source": source,
                "sourcetype": sourcetype,
                "index": index,
                "event": event,
            },
            ensure_ascii=False,
            separators=(",", ":"),
        )

    lines = [envelope(payload, _index(payload, security_index), _sourcetype(payload["event_type"]))]
    lines += [envelope(item, DETECTION_INDEX, "mcp:security") for item in _detections(payload)]
    return "\n".join(lines).encode()
