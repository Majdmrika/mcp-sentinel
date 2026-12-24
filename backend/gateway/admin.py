"""Commandes réservées à un humain, lancées avec le rôle propriétaire de la base.

La passerelle elle-même n'a pas les droits nécessaires : un agent qui la compromettrait ne pourrait
ni se fabriquer un jeton, ni lever une quarantaine.

  issue-tokens NOM=AGENT ...   crée des jetons et les affiche une seule fois, en JSON
  revoke-tokens AGENT          révoque les jetons d'un agent
  release-tool OUTIL           lève la quarantaine d'un outil
  review-rights                liste les droits accordés mais jamais utilisés
  approve-catalog              affiche les définitions actuelles du serveur, à relire avant usage
"""

import argparse
import asyncio
import json
import sys
from datetime import timedelta

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncEngine

from backend.core.config import DOCKER_SECRETS_DIR
from backend.database.engine import build_engine
from backend.database.models import AgentSession, ToolQuarantine
from backend.gateway import tokens
from backend.gateway.catalog import Catalog, load_catalog
from backend.gateway.config import GatewaySettings
from backend.gateway.events import EventType, SecurityEvent, safe_label
from backend.gateway.journal import append
from backend.gateway.policy import load_policy
from backend.gateway.upstream import Upstream


class AdminError(Exception):
    """Demande impossible ; le message est destiné à l'opérateur."""


def _event(settings: GatewaySettings, event_type: EventType, **fields: object) -> SecurityEvent:
    return SecurityEvent.model_validate(
        {
            "event_type": event_type,
            "source_component": "gateway_admin",
            "environment": settings.environment,
            **fields,
        }
    )


async def issue_tokens(
    engine: AsyncEngine,
    settings: GatewaySettings,
    requests: dict[str, str],
    lifetime: timedelta,
    operator: str,
) -> dict[str, str]:
    policy = load_policy(settings.policy_file)
    issued: dict[str, str] = {}
    async with engine.begin() as connection:
        for label, agent_id in requests.items():
            if policy is None or policy.role_of(agent_id) is None:
                raise AdminError(f"agent absent de la politique : {agent_id}")
            token, token_id = await tokens.issue(
                connection, agent_id, label, settings.gateway_url, lifetime
            )
            event = _event(
                settings,
                EventType.TOKEN_ISSUED,
                agent_id=agent_id,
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
    async with engine.begin() as connection:
        released = (
            await connection.execute(
                update(ToolQuarantine)
                .where(ToolQuarantine.tool == tool, ToolQuarantine.released_at.is_(None))
                .values(released_at=func.now(), released_by=operator, release_reason=reason)
                .returning(ToolQuarantine.server, ToolQuarantine.observed_hash)
            )
        ).one_or_none()
        if released is None:
            raise AdminError(f"aucune quarantaine en cours pour {tool}")
        await append(
            connection,
            _event(
                settings,
                EventType.TOOL_RELEASED,
                mcp_server=released.server,
                tool_name=tool,
                observed_definition_hash=released.observed_hash,
                operator=operator,
                reason=reason,
                severity="medium",
            ),
        )


async def review_rights(
    engine: AsyncEngine, settings: GatewaySettings, period: timedelta
) -> dict[str, list[str]]:
    """Droits accordés à chaque agent et jamais utilisés : autant de permissions à retirer."""
    policy = load_policy(settings.policy_file)
    if policy is None:
        raise AdminError("politique absente ou invalide")
    used: dict[str, set[str]] = {agent: set() for agent in policy.agents}
    async with engine.connect() as connection:
        sessions = await connection.execute(
            select(
                AgentSession.agent_id, AgentSession.tools, AgentSession.sensitive_resources
            ).where(AgentSession.last_seen_at > func.now() - period)
        )
        for agent_id, tools, resources in sessions:
            used.setdefault(agent_id, set()).update(tools, resources)
    unused: dict[str, list[str]] = {}
    for agent_id in policy.agents:
        role = policy.role_of(agent_id)
        for rule in role.rules if role else ():
            # Les lectures sensibles sont suivies une par une, les autres outils en bloc.
            sensitive = policy.tools[rule.tool].sensitivity == "sensitive"
            rights = rule.resources if sensitive else (rule.tool,)
            unused.setdefault(agent_id, []).extend(
                f"{rule.tool} : {right}" if sensitive else right
                for right in rights
                if right not in used[agent_id]
            )
    return unused


async def current_catalog(settings: GatewaySettings, server: str | None) -> Catalog:
    known = load_catalog(settings.catalog_file)
    name = server or (known.server if known else None)
    if name is None:
        raise AdminError("préciser --server : aucun catalogue existant")
    return Catalog.approve(name, await Upstream(settings.upstream_url).definitions())


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Administration de la passerelle MCP Sentinel.")
    commands = parser.add_subparsers(dest="command", required=True)
    issue = commands.add_parser("issue-tokens", help="créer des jetons d'agent")
    issue.add_argument("requests", nargs="+", metavar="NOM=AGENT")
    issue.add_argument("--minutes", type=int, default=60, help="durée de vie, 60 par défaut")
    revoke = commands.add_parser("revoke-tokens", help="révoquer les jetons d'un agent")
    revoke.add_argument("agent_id")
    release = commands.add_parser("release-tool", help="lever une quarantaine")
    release.add_argument("tool")
    release.add_argument("--reason", required=True)
    for command in (issue, revoke, release):
        command.add_argument("--by", required=True, help="nom de l'opérateur, inscrit au journal")
    review = commands.add_parser("review-rights", help="lister les droits jamais utilisés")
    review.add_argument("--days", type=int, default=30, help="période observée, 30 par défaut")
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
                raise AdminError("chaque demande s'écrit NOM=AGENT, avec un nom unique")
            lifetime = timedelta(minutes=options.minutes)
            return json.dumps(await issue_tokens(engine, settings, requests, lifetime, options.by))
        if options.command == "revoke-tokens":
            count = await revoke_tokens(engine, settings, options.agent_id, options.by)
            return f"{count} jeton(s) révoqué(s)\n"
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
    except (AdminError, ValueError) as exc:
        sys.stderr.write(f"ERREUR : {exc}\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
