"""Trace des gestes que la console refuse, pour qu'ils se voient dans Splunk.

La personne reçoit son refus dans tous les cas, même si le journal est en panne.
"""

import logging
import re
from typing import NamedTuple

from fastapi import Request
from sqlalchemy.exc import SQLAlchemyError

from backend.gateway.events import EventType, SecurityEvent, Severity, safe_label
from backend.gateway.journal import append

logger = logging.getLogger(__name__)

WRITING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_ORIGIN = re.compile(r"null|https?://[A-Za-z0-9.-]{1,100}(?::\d{1,5})?")


class Refusal(NamedTuple):
    reason: str
    severity: Severity
    attack_type: str
    http_status: int
    # Traces gardées par minute et par compte : un refus répété ne doit pas noyer le journal.
    per_minute: int = 20


ROLE = Refusal("rôle insuffisant", "medium", "privilege_escalation", 403)
# La session est ouverte, mais la personne ne connaît pas le mot de passe : session empruntée ?
PASSWORD = Refusal("mot de passe incorrect", "high", "authentication_anomaly", 403)
ORIGIN = Refusal("origine inattendue", "high", "control_bypass", 403)
ATTEMPTS = Refusal("trop d'essais", "high", "authentication_anomaly", 429, per_minute=1)


def requested_action(request: Request) -> str:
    """Méthode et route demandées, sans les valeurs choisies par l'appelant."""
    method = request.method if request.method in WRITING_METHODS else "autre"
    route = request.scope.get("route")
    # Sans route, le refus précède l'aiguillage : l'adresse vient telle quelle de l'appelant.
    path = route.path if route else f"/{safe_label(request.url.path.removeprefix('/'))}"
    return " ".join((method, path))


def shown_origin(request: Request) -> str | None:
    origin = request.headers.get("origin")
    if origin is None:
        return None
    return origin if _ORIGIN.fullmatch(origin) else "[origine invalide]"


async def record(request: Request, refusal: Refusal, account: str | None) -> None:
    """Écrit le refus dans le journal. ``account`` est un compte existant, ou ``None``."""
    state = request.app.state
    if not state.attempts.accept(("refus", refusal.reason, account), refusal.per_minute):
        return
    event = SecurityEvent(
        event_type=EventType.CONSOLE_REFUSED,
        source_component="console",
        environment=state.settings.environment,
        severity=refusal.severity,
        console_user=account,
        console_action=requested_action(request),
        request_origin=shown_origin(request) if refusal is ORIGIN else None,
        reason=refusal.reason,
        attack_type=refusal.attack_type,
        http_status=refusal.http_status,
    )
    try:
        async with state.engine.begin() as connection:
            await append(connection, event)
    except (SQLAlchemyError, OSError) as error:
        logger.error("Refus non journalisé (%s) : %s", refusal.reason, type(error).__name__)
