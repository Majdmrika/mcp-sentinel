"""Commandes réservées à un humain, lancées avec le rôle propriétaire de la base.

La passerelle elle-même n'a pas les droits nécessaires : un agent qui la compromettrait ne pourrait
ni se fabriquer un jeton, ni lever une quarantaine, ni s'accorder une approbation.

  issue-tokens NOM=AGENT[:UTILISATEUR] ...   crée des jetons et les affiche une seule fois, en JSON
  revoke-tokens AGENT          révoque les jetons d'un agent
  approvals                    liste les actions qui attendent un humain
  approve NUMÉRO               autorise une action, une seule fois
  refuse NUMÉRO                refuse une action
  policy-status                compare les règles d'OPA à la dernière version approuvée
  approve-policy EMPREINTE     approuve les règles d'OPA affichées par policy-status
  release-tool OUTIL           lève la quarantaine d'un outil
  review-rights                liste les droits accordés mais jamais utilisés
  delivery-status              état de l'envoi du journal vers Splunk
  retry-rejected               renvoie les événements que Splunk avait refusés
  incidents ACTION             suit les incidents : list, show, take, note, close, reopen, open
  responses ACTION             réponses préparées par l'automatisation : list, approve, refuse
  notifications                messages à l'analyste
  users ACTION                 comptes de la console : list, create, reset, disable, enable
  approve-catalog              affiche les définitions actuelles du serveur, à relire avant usage
"""

import argparse
import asyncio
import json
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import datetime, timedelta
from uuid import UUID

from sqlalchemy import and_, func, select, update
from sqlalchemy.ext.asyncio import AsyncEngine

from backend.core.config import DOCKER_SECRETS_DIR
from backend.core.verdicts import Reason
from backend.database.engine import build_engine
from backend.database.models import AgentSession, DeliveryStatus, OutboxEvent
from backend.gateway import approvals, tokens
from backend.gateway.catalog import Catalog, load_catalog
from backend.gateway.config import GatewaySettings
from backend.gateway.events import EventType, SecurityEvent, safe_label
from backend.gateway.inventory import load_inventory
from backend.gateway.journal import append
from backend.gateway.upstream import Upstream
from backend.policy_engine.opa import PolicyEngine, PolicyUnavailableError, Rules
from backend.services import accounts, governance, incident_desk
from backend.services.accounts import AccountError, Role
from backend.services.governance import GovernanceError, printable
from backend.services.incidents import Author, IncidentError

# Demande impossible ; le message est destiné à l'opérateur.
AdminError = GovernanceError


def _author(settings: GatewaySettings, operator: str) -> Author:
    return Author(operator, "gateway_admin", settings.environment)


def _event(settings: GatewaySettings, event_type: EventType, **fields: object) -> SecurityEvent:
    return SecurityEvent.model_validate(
        {
            "event_type": event_type,
            "source_component": "gateway_admin",
            "environment": settings.environment,
            **fields,
        }
    )


@asynccontextmanager
async def _policy_engine(settings: GatewaySettings) -> AsyncIterator[PolicyEngine]:
    engine = PolicyEngine(settings.opa_url)
    try:
        yield engine
    except PolicyUnavailableError as exc:
        raise AdminError(f"OPA inutilisable : {exc}") from exc
    finally:
        await engine.close()


async def _known_identity(policy_engine: PolicyEngine, identity: str) -> tuple[str, str]:
    """Agent et utilisateur connus d'OPA. L'utilisateur est facultatif s'il n'y en a qu'un."""
    agent_id, _, user_id = identity.partition(":")
    if not user_id:
        agent = (await policy_engine.rules()).rights.agents.get(agent_id)
        if agent is None:
            raise AdminError(f"agent inconnu : {agent_id}")
        if len(agent.users) != 1:
            choices = ", ".join(f"{agent_id}:{name}" for name in agent.users)
            raise AdminError(f"préciser l'utilisateur : {choices}")
        user_id = agent.users[0]
    reason = (await policy_engine.consult(agent_id, user_id)).access.reason
    if reason is not Reason.PERMITTED:
        raise AdminError(f"{agent_id} ne peut pas agir pour {user_id} ({reason})")
    return agent_id, user_id


async def issue_tokens(
    engine: AsyncEngine,
    settings: GatewaySettings,
    requests: dict[str, str],
    lifetime: timedelta,
    operator: str,
) -> dict[str, str]:
    """``requests`` associe un nom à « agent » ou « agent:utilisateur »."""
    issued: dict[str, str] = {}
    async with _policy_engine(settings) as policy_engine, engine.begin() as connection:
        for label, identity in requests.items():
            agent_id, user_id = await _known_identity(policy_engine, identity)
            token, token_id = await tokens.issue(
                connection, agent_id, user_id, label, settings.gateway_url, lifetime
            )
            event = _event(
                settings,
                EventType.TOKEN_ISSUED,
                agent_id=agent_id,
                user_id=user_id,
                token_id=token_id,
                operator=operator,
                reason=safe_label(label),
            )
            await append(connection, event)
            issued[label] = token
    return issued


async def revoke_tokens(
    engine: AsyncEngine, settings: GatewaySettings, agent_id: str, operator: str
) -> int:
    async with engine.begin() as connection:
        revoked = await tokens.revoke(connection, agent_id)
        for token_id in revoked:
            fields = {"agent_id": agent_id, "token_id": token_id, "operator": operator}
            await append(connection, _event(settings, EventType.TOKEN_REVOKED, **fields))
    return len(revoked)


async def release_tool(
    engine: AsyncEngine, settings: GatewaySettings, tool: str, operator: str, reason: str
) -> None:
    await governance.release_tool(engine, tool, _author(settings, operator), reason)


async def review_rights(
    engine: AsyncEngine, settings: GatewaySettings, period: timedelta
) -> dict[str, list[str]]:
    """Droits accordés à chaque agent et jamais utilisés : autant de permissions à retirer."""
    inventory = load_inventory(settings.tools_file)
    if inventory is None:
        raise AdminError("inventaire des outils absent ou invalide")
    async with _policy_engine(settings) as policy_engine:
        rights = (await policy_engine.rules()).rights
    used: dict[str, set[str]] = {agent: set() for agent in rights.agents}
    async with engine.connect() as connection:
        sessions = await connection.execute(
            select(
                AgentSession.agent_id, AgentSession.tools, AgentSession.sensitive_resources
            ).where(AgentSession.last_seen_at > func.now() - period)
        )
        for agent_id, tools, resources in sessions:
            used.setdefault(agent_id, set()).update(tools, resources)
    unused: dict[str, list[str]] = {}
    for agent_id, agent in rights.agents.items():
        for permission in rights.roles[agent.role].permissions:
            # Les lectures sensibles sont suivies une par une, les autres outils en bloc.
            binding = inventory.tools.get(permission.tool)
            sensitive = binding is not None and binding.sensitivity == "sensitive"
            granted = permission.resources if sensitive else (permission.tool,)
            unused.setdefault(agent_id, []).extend(
                f"{permission.tool} : {right}" if sensitive else right
                for right in granted
                if right not in used[agent_id]
            )
    return unused


# --- Approbations ---


async def list_approvals(engine: AsyncEngine) -> str:
    async with engine.connect() as connection:
        waiting = await approvals.pending(connection)
    if not waiting:
        return "Aucune action n'attend de réponse.\n"
    blocks = []
    for row in waiting:
        details = row["details"]
        shown, length = str(details["arguments"]), int(details["arguments_length"])
        warnings = [f"{item['title']} ({item['rule']})" for item in details["detections"]]
        cut = f"  ATTENTION : {length - len(shown)} caractères ne sont pas affichés.\n"
        blocks.append(
            f"Demande {row['approval_id']}\n"
            f"  {row['agent_id']}, pour {row['user_id']}, demande {row['tool']}"
            f" sur {row['resource'] or 'aucune ressource précise'}\n"
            f"  Motif : {row['reason']} ; risque : {row['risk_score']} sur 100 ;"
            f" détections : {', '.join(warnings) or 'aucune'}\n"
            f"  Demandée le {row['requested_at']:%d/%m à %H:%M:%S}"
            f", expire à {row['expires_at']:%H:%M:%S} (UTC)\n"
            f"  Arguments choisis par l'agent, secrets masqués :\n{shown}\n"
            + (cut if length > len(shown) else "")
        )
    return printable("\n".join(blocks))


async def answer_approval(
    engine: AsyncEngine,
    settings: GatewaySettings,
    approval_id: UUID,
    answer: approvals.Answer,
    operator: str,
    reason: str,
) -> None:
    author = _author(settings, operator)
    await governance.answer_approval(engine, approval_id, answer, author, reason)


# --- Versions des règles d'OPA ---


async def policy_status(engine: AsyncEngine, settings: GatewaySettings) -> str:
    """État des règles en service. Lève une erreur si aucun humain ne les a approuvées."""
    async with _policy_engine(settings) as policy_engine:
        rules = await policy_engine.rules()
    async with engine.connect() as connection:
        state = await governance.policy_state(connection, rules)
    if state.approved and state.last:
        return (
            f"Règles en service approuvées : {rules.fingerprint}\n"
            f"Par {state.last['approved_by']} le {state.last['approved_at']:%d/%m/%Y à %H:%M} (UTC)"
            f" : {state.last['reason']}\n"
        )
    raise AdminError(
        "règles en service non approuvées, la passerelle refuse tout.\n\n"
        f"{state.changes}\n\n"
        "Après lecture, et seulement si ces changements sont voulus :\n"
        f"  approve-policy {rules.fingerprint} --by NOM --reason MOTIF"
    )


async def approve_policy(
    engine: AsyncEngine, settings: GatewaySettings, wanted: str, operator: str, reason: str
) -> Rules:
    """N'approuve que les règles désignées par leur empreinte, donc celles qui ont été lues."""
    async with _policy_engine(settings) as policy_engine:
        rules = await policy_engine.rules()
    await governance.approve_policy(engine, rules, wanted, _author(settings, operator), reason)
    return rules


# --- Envoi vers Splunk ---


async def delivery_status(engine: AsyncEngine) -> str:
    pending = and_(OutboxEvent.delivered_at.is_(None), OutboxEvent.rejected_at.is_(None))
    async with engine.connect() as connection:
        status = (await connection.execute(select(DeliveryStatus.__table__))).one()
        counts = (
            await connection.execute(
                select(
                    func.count(OutboxEvent.delivered_at).label("delivered"),
                    func.count().filter(pending).label("pending"),
                    func.min(OutboxEvent.recorded_at).filter(pending).label("oldest"),
                )
            )
        ).one()
        rejections = (
            await connection.execute(
                select(OutboxEvent.rejection, func.count())
                .where(OutboxEvent.rejected_at.is_not(None))
                .group_by(OutboxEvent.rejection)
                .order_by(OutboxEvent.rejection)
            )
        ).all()

    def moment(value: datetime | None) -> str:
        return f"{value:%d/%m/%Y à %H:%M:%S} (UTC)" if value else "jamais"

    lines = [
        f"État : {status.state} depuis le {moment(status.since)}"
        + (f" : {status.detail}" if status.detail else ""),
        f"Dernière livraison confirmée : {moment(status.last_delivery_at)}",
        f"Livrés, encore dans le journal : {counts.delivered}",
        f"En attente : {counts.pending}"
        + (f", le plus ancien du {moment(counts.oldest)}" if counts.pending else ""),
        f"Refusés par Splunk : {sum(count for _, count in rejections)}",
        *(f"  {count} : {reason}" for reason, count in rejections),
    ]
    return printable("\n".join(lines) + "\n")


async def retry_rejected(
    engine: AsyncEngine, settings: GatewaySettings, operator: str, reason: str
) -> int:
    async with engine.begin() as connection:
        retried = (
            await connection.execute(
                update(OutboxEvent)
                .where(OutboxEvent.rejected_at.is_not(None))
                .values(rejected_at=None, rejection=None)
            )
        ).rowcount
        if retried:
            await append(
                connection,
                _event(
                    settings,
                    EventType.EVENTS_REQUEUED,
                    operator=operator,
                    reason=reason,
                    outcome=str(retried),
                    severity="low",
                ),
            )
    return retried


async def current_catalog(settings: GatewaySettings, server: str | None) -> Catalog:
    known = load_catalog(settings.catalog_file)
    name = server or (known.server if known else None)
    if name is None:
        raise AdminError("préciser --server : aucun catalogue existant")
    return Catalog.approve(name, await Upstream(settings.upstream_url).definitions())


# --- Comptes de la console ---


async def manage_users(options: argparse.Namespace, engine: AsyncEngine, environment: str) -> str:
    """Commande ``users``. Un mot de passe n'est affiché qu'une fois : il n'est gardé nulle part."""
    async with engine.begin() as connection:
        if options.action == "list":
            rows = await accounts.listing(connection)
            lines = [
                f"{row['name']:<24} {row['role']:<8} "
                + ("désactivé" if row["disabled_at"] else "actif")
                for row in rows
            ]
            return "\n".join(lines or ["Aucun compte."]) + "\n"
        name, operator = options.name, options.by
        if options.action in {"disable", "enable"}:
            active = options.action == "enable"
            await accounts.set_active(connection, name, active, operator, environment)
            return f"Compte {name} {'réactivé' if active else 'désactivé'}.\n"
        if options.action == "create":
            role = Role(options.role)
            password = await accounts.create(connection, name, role, operator, environment)
        else:
            password = await accounts.reset(connection, name, operator, environment)
    return f"Compte : {name}\nMot de passe, affiché une seule fois : {password}\n"


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Administration de la passerelle MCP Sentinel.")
    commands = parser.add_subparsers(dest="command", required=True)
    issue = commands.add_parser("issue-tokens", help="créer des jetons d'agent")
    issue.add_argument("requests", nargs="+", metavar="NOM=AGENT[:UTILISATEUR]")
    issue.add_argument("--minutes", type=int, default=60, help="durée de vie, 60 par défaut")
    revoke = commands.add_parser("revoke-tokens", help="révoquer les jetons d'un agent")
    revoke.add_argument("agent_id")
    release = commands.add_parser("release-tool", help="lever une quarantaine")
    release.add_argument("tool")
    release.add_argument("--reason", required=True)
    commands.add_parser("approvals", help="lister les actions qui attendent un humain")
    grant = commands.add_parser("approve", help="autoriser une action, une seule fois")
    refuse = commands.add_parser("refuse", help="refuser une action")
    for command in (grant, refuse):
        command.add_argument("approval_id", type=UUID, metavar="NUMÉRO")
        command.add_argument("--reason", required=True)
    commands.add_parser("policy-status", help="vérifier que les règles d'OPA sont approuvées")
    policy = commands.add_parser("approve-policy", help="approuver les règles d'OPA en service")
    policy.add_argument("policy_hash", metavar="EMPREINTE")
    policy.add_argument("--reason", required=True)
    commands.add_parser("delivery-status", help="état de l'envoi vers Splunk")
    retry = commands.add_parser("retry-rejected", help="renvoyer les événements refusés par Splunk")
    retry.add_argument("--reason", required=True)
    for command in (issue, revoke, release, grant, refuse, policy, retry):
        command.add_argument("--by", required=True, help="nom de l'opérateur, inscrit au journal")
    review = commands.add_parser("review-rights", help="lister les droits jamais utilisés")
    review.add_argument("--days", type=int, default=30, help="période observée, 30 par défaut")
    incident_desk.register(commands)
    users = commands.add_parser("users", help="comptes de la console").add_subparsers(
        dest="action", required=True
    )
    users.add_parser("list", help="comptes existants")
    create = users.add_parser("create", help="créer un compte et afficher son mot de passe")
    create.add_argument("--role", required=True, choices=[str(role) for role in Role])
    reset = users.add_parser("reset", help="donner un nouveau mot de passe")
    disable = users.add_parser("disable", help="désactiver un compte et fermer ses sessions")
    enable = users.add_parser("enable", help="réactiver un compte")
    for command in (create, reset, disable, enable):
        command.add_argument(
            "name", metavar="NOM", help="minuscules, chiffres, « . », « _ », « - »"
        )
        command.add_argument("--by", required=True, help="nom de l'opérateur, inscrit au journal")
    approve = commands.add_parser("approve-catalog", help="afficher un nouveau catalogue")
    approve.add_argument("--server", help="nom du serveur, s'il n'existe pas encore de catalogue")
    return parser


async def _run(options: argparse.Namespace, settings: GatewaySettings) -> str:
    if options.command == "approve-catalog":
        return (await current_catalog(settings, options.server)).to_json()
    engine = build_engine(settings)
    try:
        if options.command == "issue-tokens":
            requests = dict(item.split("=", 1) for item in options.requests if "=" in item)
            if len(requests) != len(options.requests):
                raise AdminError(
                    "chaque demande s'écrit NOM=AGENT ou NOM=AGENT:UTILISATEUR, avec un nom unique"
                )
            lifetime = timedelta(minutes=options.minutes)
            return json.dumps(await issue_tokens(engine, settings, requests, lifetime, options.by))
        if options.command == "revoke-tokens":
            count = await revoke_tokens(engine, settings, options.agent_id, options.by)
            return f"{count} jeton(s) révoqué(s)\n"
        if options.command == "approvals":
            return await list_approvals(engine)
        if options.command in {"approve", "refuse"}:
            granted = options.command == "approve"
            answer = approvals.Answer.GRANTED if granted else approvals.Answer.REFUSED
            await answer_approval(
                engine, settings, options.approval_id, answer, options.by, options.reason
            )
            return "Action autorisée une fois.\n" if granted else "Action refusée.\n"
        if options.command == "users":
            return await manage_users(options, engine, settings.environment)
        if options.command == "incidents":
            return printable(await incident_desk.run(options, engine, settings.environment))
        if options.command == "responses":
            return printable(await incident_desk.answer(options, engine, settings.environment))
        if options.command == "notifications":
            return printable(await incident_desk.inbox(options, engine))
        if options.command == "delivery-status":
            return await delivery_status(engine)
        if options.command == "retry-rejected":
            count = await retry_rejected(engine, settings, options.by, options.reason)
            return f"{count} événement(s) à renvoyer\n"
        if options.command == "policy-status":
            return await policy_status(engine, settings)
        if options.command == "approve-policy":
            rules = await approve_policy(
                engine, settings, options.policy_hash, options.by, options.reason
            )
            return f"Règles approuvées : {rules.fingerprint}\n"
        if options.command == "review-rights":
            rights = await review_rights(engine, settings, timedelta(days=options.days))
            return json.dumps(rights, ensure_ascii=False, indent=2) + "\n"
        await release_tool(engine, settings, options.tool, options.by, options.reason)
        return f"Quarantaine levée : {options.tool}\n"
    finally:
        await engine.dispose()


def main() -> int:
    options = _parser().parse_args()
    secrets_dir = DOCKER_SECRETS_DIR if DOCKER_SECRETS_DIR.is_dir() else None
    settings = GatewaySettings(_secrets_dir=secrets_dir, database_user="sentinel")
    try:
        sys.stdout.write(asyncio.run(_run(options, settings)))
    except (AdminError, AccountError, IncidentError, ValueError) as exc:
        sys.stderr.write(f"ERREUR : {exc}\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
