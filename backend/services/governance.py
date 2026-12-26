"""Décisions réservées à un humain : règles d'OPA, actions des agents, outils en quarantaine.

Partagé par la commande d'administration et par la console. La passerelle n'a pas les droits
nécessaires : un agent qui la compromettrait ne pourrait pas s'accorder ce qu'elle refuse.
"""

import difflib
from collections.abc import Sequence
from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import RowMapping, func, select, update
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from backend.database.models import ToolQuarantine
from backend.gateway import approvals
from backend.gateway.approvals import Answer
from backend.gateway.events import EventType, SecurityEvent
from backend.gateway.journal import append
from backend.policy_engine.opa import Rules
from backend.security_engine.texts import has_invisible
from backend.services.incidents import Author

MIN_HASH_LENGTH = 12


class GovernanceError(Exception):
    """Demande impossible ; le message est destiné à l'opérateur."""


def printable(value: object) -> str:
    """Neutralise les caractères qui pourraient tromper l'humain ou commander son terminal."""
    return "".join(
        char
        if char in "\n\t" or (char.isprintable() and not has_invisible(char))
        else f"\\u{ord(char):04x}"
        for char in str(value)
    )


def _event(author: Author, event_type: EventType, **fields: object) -> SecurityEvent:
    return SecurityEvent.model_validate(
        {
            "event_type": event_type,
            "source_component": author.component,
            "environment": author.environment,
            "operator": author.name,
            **fields,
        }
    )


# --- Actions demandées par un agent ---


async def answer_approval(
    engine: AsyncEngine, approval_id: UUID, answer: Answer, author: Author, reason: str
) -> None:
    granted = answer is Answer.GRANTED
    async with engine.begin() as connection:
        row = await approvals.decide(connection, approval_id, answer, author.name, reason)
        if row is None:
            raise GovernanceError("demande inconnue, expirée ou déjà traitée")
        if granted and author.name.casefold() == row["user_id"].casefold():
            raise GovernanceError("l'utilisateur de l'agent ne peut pas approuver sa propre action")
        await append(
            connection,
            _event(
                author,
                EventType.APPROVAL_GRANTED if granted else EventType.APPROVAL_REFUSED,
                correlation_id=row["correlation_id"],
                approval_id=approval_id,
                agent_id=row["agent_id"],
                user_id=row["user_id"],
                tool_name=row["tool"],
                resource=row["resource"],
                args_hash=row["args_hash"],
                risk_score=row["risk_score"],
                reason=reason,
                severity="low",
            ),
        )


# --- Outils en quarantaine ---


async def quarantines(connection: AsyncConnection) -> Sequence[RowMapping]:
    """Outils bloqués en ce moment."""
    query = (
        select(ToolQuarantine.__table__)
        .where(ToolQuarantine.released_at.is_(None))
        .order_by(ToolQuarantine.quarantined_at)
    )
    return (await connection.execute(query)).mappings().all()


async def release_tool(engine: AsyncEngine, tool: str, author: Author, reason: str) -> None:
    async with engine.begin() as connection:
        released = (
            await connection.execute(
                update(ToolQuarantine)
                .where(ToolQuarantine.tool == tool, ToolQuarantine.released_at.is_(None))
                .values(released_at=func.now(), released_by=author.name, release_reason=reason)
                .returning(ToolQuarantine.server, ToolQuarantine.observed_hash)
            )
        ).one_or_none()
        if released is None:
            raise GovernanceError(f"aucune quarantaine en cours pour {tool}")
        await append(
            connection,
            _event(
                author,
                EventType.TOOL_RELEASED,
                mcp_server=released.server,
                tool_name=tool,
                observed_definition_hash=released.observed_hash,
                reason=reason,
                severity="medium",
            ),
        )


# --- Versions des règles d'OPA ---


@dataclass(frozen=True, slots=True)
class PolicyState:
    """Règles en service, comparées à la dernière version qu'un humain a approuvée."""

    rules: Rules
    # Dernière version approuvée, qui peut différer de celle en service.
    last: RowMapping | None
    # Différences avec cette version. Vide quand les règles en service sont approuvées.
    changes: str

    @property
    def approved(self) -> bool:
        return self.last is not None and self.last["policy_hash"] == self.rules.fingerprint


def _changes(before: dict[str, str], after: dict[str, str]) -> str:
    lines: list[str] = []
    for name in sorted(before.keys() | after.keys()):
        old, new = (content.get(name, "").splitlines() for content in (before, after))
        lines += difflib.unified_diff(
            old, new, f"approuvé {name}", f"en service {name}", lineterm=""
        )
    return printable("\n".join(lines))


async def policy_state(connection: AsyncConnection, rules: Rules) -> PolicyState:
    last = await approvals.approved_policy(connection)
    return PolicyState(rules, last, _changes(last["content"] if last else {}, rules.content))


async def approve_policy(
    engine: AsyncEngine, rules: Rules, wanted: str, author: Author, reason: str
) -> None:
    """N'approuve que les règles désignées par leur empreinte, donc celles qui ont été lues."""
    if len(wanted) < MIN_HASH_LENGTH or not rules.fingerprint.startswith(wanted):
        raise GovernanceError("cette empreinte n'est pas celle des règles en service")
    async with engine.begin() as connection:
        previous = await approvals.approved_policy_hash(connection)
        await approvals.approve_policy(
            connection, rules.fingerprint, rules.content, author.name, reason
        )
        await append(
            connection,
            _event(
                author,
                EventType.POLICY_APPROVED,
                policy_id=rules.policy_id,
                policy_hash=rules.fingerprint,
                approved_policy_hash=previous,
                reason=reason,
                severity="medium",
            ),
        )
