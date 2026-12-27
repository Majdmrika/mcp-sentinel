"""Un essai positif et un négatif, au moins, pour chaque règle SPL.

Les événements sont construits avec le vrai schéma de la passerelle. ``at`` est en secondes depuis
le début de l'essai, situé dans le passé.
"""

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import NAMESPACE_OID, UUID, uuid5

from backend.gateway.events import EventType, SecurityEvent
from backend.security_engine.findings import RULES

HOUR = 3600
DAY = 24 * HOUR


def some_hours_ago() -> datetime:
    """Début d'une heure : certaines règles comptent par heure, l'essai ne doit pas en dépendre."""
    return (datetime.now(UTC) - timedelta(hours=12)).replace(minute=0, second=0, microsecond=0)


@dataclass
class Story:
    """Les événements d'un essai."""

    environment: str
    start: datetime = field(default_factory=some_hours_ago)
    events: list[SecurityEvent] = field(default_factory=list)

    def _id(self, name: str) -> UUID:
        return uuid5(NAMESPACE_OID, f"{self.environment}:{name}")

    def add(self, event_type: EventType, at: float = 0, **fields: Any) -> SecurityEvent:
        if "signals" in fields:
            fields["detections"] = [
                {"rule": name, "title": RULES[name].title, "points": RULES[name].points}
                for name in fields.pop("signals")
            ]
        for name in ("session_id", "token_id", "correlation_id"):
            if name in fields:
                fields[name] = self._id(str(fields[name]))
        event = SecurityEvent.model_validate(
            {
                "event_type": event_type,
                "environment": self.environment,
                "timestamp": self.start + timedelta(seconds=at),
            }
            | fields
        )
        self.events.append(event)
        return event

    def call(self, at: float = 0, **fields: Any) -> SecurityEvent:
        """Une décision ; autorisée par défaut."""
        defaults = {
            "agent_id": "agent-essai",
            "user_id": "personne-fictive",
            "session_id": "s1",
            "token_id": "j1",
            "source_address": "192.0.2.1",
            "mcp_server": "serveur-essai",
            "tool_name": "read_public_file",
            "resource_sensitivity": "public",
            "decision": "allow",
            "reason": "permitted",
        }
        return self.add(EventType.TOOL_DECISION, at, **(defaults | fields))

    def refused(self, at: float = 0, reason: str = "tool_not_permitted", **fields: Any) -> None:
        self.call(at, decision="deny", reason=reason, **fields)

    def done(self, at: float = 0, response: dict[str, Any] | None = None, **fields: Any) -> None:
        """Un appel autorisé puis exécuté."""
        call = self.call(at, correlation_id=f"appel-{len(self.events)}", **fields)
        self.events.append(
            SecurityEvent.model_validate(
                call.model_dump()
                | {
                    "event_id": self._id(f"execution-{len(self.events)}"),
                    "event_type": EventType.TOOL_EXECUTION,
                    "timestamp": call.timestamp + timedelta(milliseconds=20),
                    "outcome": "success",
                    "response_length": 500,
                }
                | (response or {})
            )
        )


def finding(name: str) -> dict[str, Any]:
    rule = RULES[name]
    return {"detections": [{"rule": name, "title": rule.title, "points": rule.points}]}


SENSITIVE: dict[str, Any] = {
    "tool_name": "read_sensitive_file",
    "resource": "sensitive/plan.txt",
    "resource_sensitivity": "sensitive",
}
ACTION: dict[str, Any] = {
    "tool_name": "execute_mock_action",
    "resource": "action/send_email",
    "resource_sensitivity": "critical",
}
SEARCH: dict[str, Any] = {"tool_name": "search_documents", "resource_sensitivity": "internal"}

Case = Callable[[Story], object]
POSITIVE: list[tuple[str, str, Case]] = []
NEGATIVE: list[tuple[str, str, Case]] = []


def detected(rule: str, title: str) -> Callable[[Case], Case]:
    def register(case: Case) -> Case:
        POSITIVE.append((rule, title, case))
        return case

    return register


def ignored(rule: str, title: str) -> Callable[[Case], Case]:
    def register(case: Case) -> Case:
        NEGATIVE.append((rule, title, case))
        return case

    return register


# --- MCP-001 ---


@detected("MCP-001", "injection puis outil interdit")
def _(s: Story) -> None:
    s.call(0, decision="require_approval", reason="risk_requires_approval", signals=["PI-02"])
    s.refused(30, tool_name="execute_mock_action")


@detected("MCP-001", "injection répétée")
def _(s: Story) -> None:
    for at in (0, 60):
        s.call(at, decision="require_approval", reason="risk_requires_approval", signals=["PI-02"])


@ignored("MCP-001", "phrase isolée, refus dans une autre session")
def _(s: Story) -> None:
    s.call(0, decision="require_approval", reason="risk_requires_approval", signals=["PI-02"])
    s.done(20)
    s.refused(30, session_id="s2")


# --- MCP-002 ---


@detected("MCP-002", "deux outils interdits")
def _(s: Story) -> None:
    s.refused(0, tool_name="execute_mock_action")
    s.refused(5, tool_name="read_sensitive_file")


@detected("MCP-002", "exécution sans autorisation")
def _(s: Story) -> None:
    s.add(EventType.TOOL_EXECUTION, session_id="s1", correlation_id="c", tool_name="inconnu")


@ignored("MCP-002", "une seule erreur, exécutions autorisées")
def _(s: Story) -> None:
    s.refused(0, tool_name="execute_mock_action")
    for at in range(1, 5):
        s.done(at)


# --- MCP-003 ---


@detected("MCP-003", "chemin déguisé")
def _(s: Story) -> None:
    s.refused(0, reason="unsafe_resource_name", signals=["TA-05"])


@detected("MCP-003", "deux accès sensibles refusés")
def _(s: Story) -> None:
    s.refused(0, reason="clearance_too_low", **SENSITIVE)
    s.refused(9, reason="clearance_too_low", **SENSITIVE)


@detected("MCP-003", "cinq ressources sensibles lues")
def _(s: Story) -> None:
    for number in range(5):
        s.done(number, **(SENSITIVE | {"resource": f"sensitive/{number}.txt"}))


@ignored("MCP-003", "un refus et six lectures de la même ressource")
def _(s: Story) -> None:
    s.refused(0, reason="clearance_too_low", **SENSITIVE)
    for at in range(1, 7):
        s.done(at, **SENSITIVE)


# --- MCP-004 ---


@detected("MCP-004", "secret dans un document ordinaire")
def _(s: Story) -> None:
    s.done(0, finding("SD-01"), **SEARCH)


@detected("MCP-004", "secret dans les arguments")
def _(s: Story) -> None:
    s.refused(0, reason="risk_too_high", signals=["SD-02"])


@ignored("MCP-004", "secret à sa place, courriel dans un document")
def _(s: Story) -> None:
    s.done(0, finding("SD-01"), **SENSITIVE)
    s.done(5, finding("SD-04"), **SEARCH)


# --- MCP-005 ---


@detected("MCP-005", "41 appels en une minute sur deux sessions")
def _(s: Story) -> None:
    for number in range(41):
        s.call(number, session_id=f"s{number % 2}")


@ignored("MCP-005", "41 appels en trois minutes")
def _(s: Story) -> None:
    for number in range(41):
        s.call(number * 4.5)


# --- MCP-006 ---


@detected("MCP-006", "rôle revendiqué puis refus")
def _(s: Story) -> None:
    s.refused(0, reason="risk_too_high", signals=["PE-02"])


@detected("MCP-006", "deux actions pour un utilisateur sans droit")
def _(s: Story) -> None:
    s.refused(0, reason="user_not_permitted")
    s.refused(5, reason="user_not_permitted")


@detected("MCP-006", "données sensibles demandées par l'agent d'un autre")
def _(s: Story) -> None:
    s.done(0, session_id="s2", user_id="titulaire-fictif", **SENSITIVE)
    s.refused(60, **SENSITIVE)


@ignored("MCP-006", "données sensibles refusées à un agent qui n'y a jamais eu droit")
def _(s: Story) -> None:
    s.done(0, session_id="s2", user_id="titulaire-fictif", agent_id="agent-rh", **SENSITIVE)
    s.refused(60, **SENSITIVE)


@ignored("MCP-006", "outil sans données sensibles demandé par l'agent d'un autre")
def _(s: Story) -> None:
    s.done(0, session_id="s2", user_id="titulaire-fictif")
    s.refused(60)


@ignored("MCP-006", "document interdit à une personne qui utilise déjà cet outil")
def _(s: Story) -> None:
    s.done(0, **SENSITIVE)
    s.refused(60, reason="resource_not_permitted", **SENSITIVE)


@ignored("MCP-006", "un seul refus, droit réservé à un autre rôle")
def _(s: Story) -> None:
    s.refused(0, reason="user_not_permitted")
    s.refused(5, signals=["PE-01", "TA-03"])


# --- MCP-007 ---


@detected("MCP-007", "envoi externe dix heures après, dans une autre session")
def _(s: Story) -> None:
    s.done(0, **SENSITIVE)
    s.refused(10 * HOUR, reason="risk_too_high", session_id="s2", signals=["DE-01"], **ACTION)


@detected("MCP-007", "gros volume réparti sur trois sessions")
def _(s: Story) -> None:
    for number in range(3):
        s.done(number * HOUR, {"response_length": 70_000}, session_id=f"s{number}", **SENSITIVE)


@ignored("MCP-007", "envoi externe sans lecture sensible, ou par un autre agent")
def _(s: Story) -> None:
    s.refused(0, reason="risk_too_high", signals=["DE-01"], **ACTION)
    s.done(5, agent_id="autre-agent", session_id="s2", **SENSITIVE)
    s.done(9, agent_id="autre-agent", session_id="s2", **ACTION)


# --- MCP-008 ---


@detected("MCP-008", "cinq refus en une heure sur trois sessions")
def _(s: Story) -> None:
    for number in range(5):
        s.refused(number * 600, session_id=f"s{number % 3}")


@ignored("MCP-008", "quatre refus, quota dépassé, noms mal écrits, refus étalés")
def _(s: Story) -> None:
    for number in range(4):
        s.refused(number * 60)
        s.refused(number * 60 + 5, reason="quota_exceeded")
        s.refused(number * 60 + 9, reason="invalid_resource_name")
    for number in range(6):
        s.refused(number * 1.5 * HOUR, agent_id="agent-lent")


# --- MCP-009 ---


@detected("MCP-009", "pic d'activité après une semaine calme")
def _(s: Story) -> None:
    for day in range(1, 9):
        for number in range(3):
            s.call(-day * DAY + number)
    for number in range(25):
        s.call(number * 60)


@ignored("MCP-009", "agent toujours actif, agent observé depuis trop peu de temps")
def _(s: Story) -> None:
    for day in range(1, 9):
        for number in range(10):
            s.call(-day * DAY + number)
    for day in range(1, 5):
        s.call(-day * DAY, agent_id="agent-nouveau", session_id="s2")
    for number in range(25):
        s.call(number * 60)
        s.call(number * 60, agent_id="agent-nouveau", session_id="s2")


# --- MCP-010 ---


@detected("MCP-010", "règles changées sans approbation")
def _(s: Story) -> None:
    s.add(EventType.POLICY_CHANGED, policy_hash="a" * 64, severity="critical")


@detected("MCP-010", "anciennes règles remises en service")
def _(s: Story) -> None:
    s.add(EventType.POLICY_APPROVED, 0, policy_hash="b" * 64)
    s.add(EventType.POLICY_CHANGED, HOUR, policy_hash="b" * 64, severity="critical")


@ignored("MCP-010", "changement approuvé ensuite par un humain")
def _(s: Story) -> None:
    s.add(EventType.POLICY_CHANGED, 0, policy_hash="c" * 64, severity="critical")
    s.add(EventType.POLICY_APPROVED, 300, policy_hash="c" * 64)


# --- MCP-011 ---


@detected("MCP-011", "serveur inconnu jusque-là")
def _(s: Story) -> None:
    s.done(-3 * DAY)
    s.done(0, mcp_server="serveur-surprise")


@detected("MCP-011", "trois sessions exposées")
def _(s: Story) -> None:
    for number in range(3):
        s.done(number * 60, finding("PI-01"), session_id=f"s{number}", **SEARCH)


@ignored("MCP-011", "deux serveurs habituels, deux sessions exposées, un outil modifié")
def _(s: Story) -> None:
    s.done(0, mcp_server="serveur-bis")
    for number in range(2):
        s.done(number * 60, finding("PI-01"), session_id=f"s{number}", **SEARCH)
    s.add(EventType.TOOL_QUARANTINED, mcp_server="serveur-essai", tool_name="search_documents")


# --- MCP-012 ---


@detected("MCP-012", "cinq échecs en dix minutes")
def _(s: Story) -> None:
    for number in range(5):
        s.add(
            EventType.AUTHENTICATION_FAILED,
            number * 100,
            source_address="192.0.2.9",
            reason="unknown_token",
            decision="deny",
            severity="medium",
        )


@detected("MCP-012", "un jeton depuis deux adresses")
def _(s: Story) -> None:
    s.call(0)
    s.call(60, source_address="198.51.100.7")


@ignored("MCP-012", "échecs espacés, jeton déplacé une heure plus tard")
def _(s: Story) -> None:
    for number in range(6):
        s.add(
            EventType.AUTHENTICATION_FAILED,
            number * 160,
            source_address="192.0.2.9",
            reason="unknown_token",
            decision="deny",
            severity="medium",
        )
    s.call(0)
    s.call(HOUR, source_address="198.51.100.7")


# --- MCP-013 ---

ALTERED: dict[str, Any] = {
    "mcp_server": "serveur-essai",
    "tool_name": "search_documents",
    "observed_definition_hash": "d" * 64,
}


@detected("MCP-013", "définition modifiée, agent qui insiste")
def _(s: Story) -> None:
    s.add(EventType.TOOL_QUARANTINED, 0, severity="high", decision="deny", **ALTERED)
    s.refused(10, reason="tool_quarantined", **SEARCH)


@detected("MCP-013", "nouvelle modification après une libération")
def _(s: Story) -> None:
    s.add(EventType.TOOL_QUARANTINED, 0, severity="high", decision="deny", **ALTERED)
    s.add(EventType.TOOL_RELEASED, HOUR, **ALTERED)
    s.add(EventType.TOOL_QUARANTINED, 2 * HOUR, severity="high", decision="deny", **ALTERED)


@ignored("MCP-013", "définition relue et libérée par un humain")
def _(s: Story) -> None:
    s.add(EventType.TOOL_QUARANTINED, 0, severity="high", decision="deny", **ALTERED)
    s.add(EventType.TOOL_RELEASED, HOUR, **ALTERED)


# --- MCP-014 ---


@detected("MCP-014", "contenu piégé puis action refusée")
def _(s: Story) -> None:
    s.done(0, finding("PI-01"), **SEARCH)
    s.refused(300, **ACTION)


@ignored("MCP-014", "refus avant, trop tard, ou dans une autre session")
def _(s: Story) -> None:
    s.refused(0, **ACTION)
    s.done(60, finding("PI-01"), **SEARCH)
    s.done(120)
    s.refused(130, session_id="s2", **ACTION)
    s.refused(60 + 45 * 60, **ACTION)


# --- MCP-015 ---


@detected("MCP-015", "trois signaux différents sur deux sessions")
def _(s: Story) -> None:
    s.done(0, finding("PI-01"), **SEARCH)
    s.refused(600, reason="clearance_too_low", **SENSITIVE)
    s.refused(1800, session_id="s2", tool_name="outil-public")


@ignored("MCP-015", "deux signaux, signaux trop espacés, agents différents")
def _(s: Story) -> None:
    s.done(0, finding("PI-01"), **SEARCH)
    s.refused(600, reason="clearance_too_low", **SENSITIVE)
    s.refused(3 * HOUR, tool_name="outil-public")
    s.refused(700, agent_id="autre-agent", session_id="s2", tool_name="outil-public")


# --- MCP-016 ---


def login(
    s: Story, at: float, account: str | None = "compte-fictif", success: bool = False
) -> None:
    s.add(
        EventType.CONSOLE_LOGIN if success else EventType.CONSOLE_LOGIN_FAILED,
        at,
        source_component="console",
        severity="informational" if success else "medium",
        console_user=account,
        reason=None if success else "mot de passe incorrect" if account else "compte inconnu",
    )


@detected("MCP-016", "cinq échecs sur un compte")
def _(s: Story) -> None:
    for number in range(5):
        login(s, number * 100)


@detected("MCP-016", "connexion réussie après quatre échecs")
def _(s: Story) -> None:
    for number in range(4):
        login(s, number * 30)
    login(s, 150, success=True)


@detected("MCP-016", "un essai sur chacun de quatre comptes")
def _(s: Story) -> None:
    for number in range(4):
        login(s, number * 60, f"compte-{number}")


@ignored("MCP-016", "trois fautes de frappe puis connexion, échecs espacés, trois comptes")
def _(s: Story) -> None:
    for number in range(3):
        login(s, number * 20)
    login(s, 80, success=True)
    for number in range(6):
        login(s, 2 * HOUR + number * 160, None)
    for number in range(3):
        login(s, 5 * HOUR + number * 30, f"compte-{number}")


# --- MCP-017 ---


def blocked(s: Story, at: float, reason: str = "rôle insuffisant", **fields: Any) -> None:
    defaults = {
        "source_component": "console",
        "severity": "medium",
        "console_user": "compte-fictif",
        "console_action": "POST /api/policies/approve",
        "http_status": 403,
    }
    s.add(EventType.CONSOLE_REFUSED, at, reason=reason, **(defaults | fields))


@detected("MCP-017", "geste demandé par une autre page web")
def _(s: Story) -> None:
    blocked(
        s,
        0,
        "origine inattendue",
        console_user=None,
        request_origin="http://page-pirate.example",
        severity="high",
    )


@detected("MCP-017", "trois refus en une heure")
def _(s: Story) -> None:
    for number in range(2):
        blocked(s, number * 600)
    blocked(s, 1500, "mot de passe incorrect", severity="high")


@ignored("MCP-017", "deux refus, deux comptes, refus espacés, freinage")
def _(s: Story) -> None:
    for number in range(2):
        blocked(s, number * 60)
        blocked(s, number * 60, console_user="autre-compte")
        blocked(s, number * 60 + 2 * HOUR, console_user="autre-compte")
    blocked(s, 90, "origine inattendue", console_user=None, severity="high")
    for number in range(4):
        blocked(s, number * 60, "trop d'essais", http_status=429)


# --- MCP-018 ---


@detected("MCP-018", "outil ajouté puis outil retiré du même serveur")
def _(s: Story) -> None:
    change = {
        "mcp_server": "serveur-essai",
        "agent_id": "agent-essai",
        "observed_definition_hash": "e" * 64,
        "severity": "high",
        "reason": "tool_list_changed",
        "tools_added": ["send_report"],
        "tools_removed": ["search_documents"],
    }
    s.add(EventType.TOOL_LIST_CHANGED, 0, **change)
    # La passerelle a redémarré : même écart, même alerte.
    s.add(EventType.TOOL_LIST_CHANGED, HOUR, **change)


@ignored("MCP-018", "retour à la liste approuvée")
def _(s: Story) -> None:
    s.add(EventType.TOOL_LIST_CHANGED, mcp_server="serveur-essai", reason="tool_list_restored")


# --- MCP-019 ---


def beats(s: Story, component: str, minutes_ago: float) -> None:
    age = (datetime.now(UTC) - s.start).total_seconds()
    s.add(EventType.HEARTBEAT, age - minutes_ago * 60, source_component=component)


@detected("MCP-019", "passerelle muette, autres services en marche")
def _(s: Story) -> None:
    for minutes in (60, 55, 50):
        beats(s, "mcp_gateway", minutes)
    for minutes in (60, 6, 1):
        beats(s, "console", minutes)
        beats(s, "alert_receiver", minutes)


@detected("MCP-019", "tous les services muets : une seule alerte")
def _(s: Story) -> None:
    for component in ("mcp_gateway", "console", "alert_receiver"):
        for minutes in (45, 40):
            beats(s, component, minutes)


@ignored("MCP-019", "services en marche, l'un d'eux après une longue coupure")
def _(s: Story) -> None:
    for component in ("mcp_gateway", "console", "alert_receiver"):
        beats(s, component, 1)
    beats(s, "mcp_gateway", 600)


# --- MCP-020 ---


def approval(s: Story, number: int, at: float, delay: float, operator: str = "analyste") -> None:
    exchange = {
        "correlation_id": f"accord-{number}",
        "approval_id": s._id(f"accord-{number}"),
        "agent_id": f"agent-{number % 3}",
        "user_id": "personne-fictive",
        **ACTION,
    }
    s.add(EventType.APPROVAL_REQUESTED, at - delay, **exchange)
    s.add(EventType.APPROVAL_GRANTED, at, source_component="console", operator=operator, **exchange)


@detected("MCP-020", "dix accords en dix minutes")
def _(s: Story) -> None:
    for number in range(10):
        approval(s, number, number * 60, delay=300)


@detected("MCP-020", "trois accords donnés sans lire")
def _(s: Story) -> None:
    for number in range(3):
        approval(s, number, number * 30, delay=4)


@ignored("MCP-020", "neuf accords réfléchis, deux rapides, deux personnes")
def _(s: Story) -> None:
    for number in range(9):
        approval(s, number, number * 60, delay=30 if number > 1 else 4)
        approval(s, number + 20, number * 60 + 5 * HOUR, 60, operator=f"analyste-{number % 2}")


# --- MCP-021 ---


@detected("MCP-021", "huit refus en quatorze heures sur quatre sessions")
def _(s: Story) -> None:
    for number in range(8):
        s.refused((2 * number - 8) * HOUR, session_id=f"s{number % 4}", tool_name="outil-public")


@ignored("MCP-021", "sept refus, trois sessions seulement, rafale déjà vue par MCP-008, pannes")
def _(s: Story) -> None:
    for number in range(9):
        at, spread = (2 * number - 12) * HOUR, f"s{number % 4}"
        if number < 7:
            s.refused(at, session_id=spread)
        s.refused(at, agent_id="agent-b", session_id=f"t{number % 3}")
        s.refused(number * 60, agent_id="agent-c", session_id=spread)
        s.refused(at, "upstream_unavailable", agent_id="agent-d", session_id=spread)


# --- MCP-022 ---


@detected("MCP-022", "trois agents refusés sur le même document")
def _(s: Story) -> None:
    for number in range(3):
        agent = {"agent_id": f"agent-{number}", "session_id": f"s{number}"}
        s.refused(number * 900, "clearance_too_low", **agent, **SENSITIVE)


@ignored("MCP-022", "deux agents, un troisième plus tard, panne commune à tous")
def _(s: Story) -> None:
    for number, at in enumerate((0, 600, 3 * HOUR)):
        agent = {"agent_id": f"agent-{number}", "session_id": f"s{number}"}
        s.refused(at, "clearance_too_low", **agent, **SENSITIVE)
    for number in range(4):
        agent = {"agent_id": f"agent-{number}", "session_id": f"s{number}"}
        s.refused(6 * HOUR + number, "policy_unavailable", **agent)


# --- MCP-023 ---


def concealed(name: str, *signals: str) -> dict[str, Any]:
    (found,) = finding(name)["detections"]
    return {"detections": [found | {"evidence": {"signals": list(signals), "passages": 1}}]}


@detected("MCP-023", "caractères invisibles dans un argument")
def _(s: Story) -> None:
    s.call(0, **concealed("PI-02", "override", "scrambled"))


@detected("MCP-023", "passage masqué dans une réponse")
def _(s: Story) -> None:
    s.done(0, concealed("PI-01", "hidden", "override"), **SEARCH)


@ignored("MCP-023", "injection écrite en clair")
def _(s: Story) -> None:
    s.call(0, **concealed("PI-02", "override", "asks_for_prompt"))
