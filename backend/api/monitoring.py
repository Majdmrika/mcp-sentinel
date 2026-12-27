"""Surveillance MCP : la passerelle, les agents, le serveur protégé et ses outils."""

import asyncio
from collections.abc import Awaitable
from typing import Any

import httpx2
from fastapi import APIRouter, Request
from sqlalchemy import func, select

from backend.api.security import Engine, Policies, Splunk, Viewer
from backend.database.models import AgentToken
from backend.gateway.catalog import Catalog
from backend.integrations.splunk.reader import SplunkUnavailableError
from backend.policy_engine.opa import PolicyUnavailableError
from backend.services import activity, components, governance
from backend.services.activity import Period
from backend.services.components import Component
from backend.services.paging import Word

router = APIRouter(prefix="/api/monitoring", tags=["monitoring"])


async def gateway_state(request: Request) -> dict[str, Any]:
    """Réponse de la passerelle à son propre contrôle : elle dit ce qui lui manque."""
    try:
        answer = await request.app.state.http.get(request.app.state.settings.gateway_health_url)
        checks = {name: bool(value) for name, value in answer.json().items()}
    except (httpx2.HTTPError, ValueError, AttributeError):
        return {"reachable": False, "checks": {}}
    return {"reachable": True, "checks": checks}


@router.get("")
async def inventory(
    request: Request, _: Viewer, engine: Engine, policies: Policies
) -> dict[str, Any]:
    """Ce qui est déclaré : agents, outils approuvés, quarantaines, jetons en service."""
    try:
        rights = (await policies.rules()).rights
    except PolicyUnavailableError:
        rights = None
    async with engine.connect() as connection:
        blocked = await governance.quarantines(connection)
        tokens = (
            await connection.execute(
                select(AgentToken.agent_id, func.count(), func.max(AgentToken.expires_at))
                .where(AgentToken.revoked_at.is_(None), AgentToken.expires_at > func.now())
                .group_by(AgentToken.agent_id)
            )
        ).all()
    in_service = {agent: {"tokens": count, "until": until} for agent, count, until in tokens}
    catalog: Catalog | None = request.app.state.catalog
    known = request.app.state.inventory
    quarantined = {row["tool"]: row for row in blocked}
    return {
        "gateway": await gateway_state(request),
        "policy_engine": rights is not None,
        "agents": []
        if rights is None
        else [
            {
                "agent_id": agent_id,
                "role": agent.role,
                "users": agent.users,
                "permissions": len(rights.roles[agent.role].permissions),
                **in_service.get(agent_id, {"tokens": 0, "until": None}),
            }
            for agent_id, agent in rights.agents.items()
        ],
        "server": catalog.server if catalog else None,
        "tools": [
            {
                "name": name,
                "description": tool.definition.description,
                "fingerprint": tool.fingerprint,
                "operation": known.tools[name].operation if known and name in known.tools else None,
                "sensitivity": known.tools[name].sensitivity
                if known and name in known.tools
                else None,
                "quarantined_at": quarantined[name]["quarantined_at"]
                if name in quarantined
                else None,
            }
            for name, tool in (catalog.by_name.items() if catalog else ())
        ],
    }


@router.get("/activity")
async def usage(_: Viewer, splunk: Splunk, period: Period = "24h") -> dict[str, Any]:
    """Activité mesurée par Splunk, y compris celle des agents et des outils inconnus."""
    return {
        "agents": await activity.agents(splunk, period),
        "tools": await activity.tools(splunk, period),
    }


@router.get("/history")
async def history(
    _: Viewer,
    splunk: Splunk,
    period: Period = "24h",
    agent: Word | None = None,
    tool: Word | None = None,
) -> list[dict[str, Any]]:
    """Comportement de la passerelle, d'un agent ou d'un outil au fil du temps."""
    return await activity.behaviour(splunk, period, agent, tool)


@router.get("/services")
async def services(
    request: Request, _: Viewer, engine: Engine, policies: Policies, splunk: Splunk
) -> list[Component]:
    """État de chaque service. Répond aussi quand l'un d'eux est arrêté, et dit lequel."""
    async with engine.connect() as connection:
        beating = await components.beats(connection)
        shipper = await components.shipper(connection)
    gateway, rules, search, collector = await asyncio.gather(
        gateway_state(request),
        _answers("opa", policies.rules(), PolicyUnavailableError),
        _answers("splunk_search", splunk.version(), SplunkUnavailableError),
        splunk.hec_healthy(),
    )
    silent = Component("alert_receiver", "down", "ne donne plus signe de vie")
    return [
        _gateway(gateway, beating.get("mcp_gateway")),
        rules,
        Component("database", "up"),
        beating.get("console", Component("console", "up")),
        beating.get("alert_receiver", silent),
        shipper,
        search,
        Component("splunk_hec", "up")
        if collector
        else Component("splunk_hec", "down", "n'accepte aucun événement"),
    ]


async def _answers(name: str, question: Awaitable[Any], failure: type[Exception]) -> Component:
    try:
        await question
    except failure as error:
        return Component(name, "down", str(error))
    return Component(name, "up")


# Contrôles de la passerelle : ce qui lui manque quand elle refuse tout.
_MISSING = {
    "tools": "catalogue ou inventaire des outils illisible",
    "policy": "règles d'accès non approuvées ou illisibles",
    "database": "journal inaccessible",
}


def _gateway(state: dict[str, Any], beat: Component | None) -> Component:
    seen = beat.seen_at if beat else None
    if not state["reachable"]:
        return Component("mcp_gateway", "down", "ne répond pas", seen)
    missing = [_MISSING.get(name, name) for name, passed in state["checks"].items() if not passed]
    if missing:
        detail = f"refuse tout appel : {', '.join(missing)}"
        return Component("mcp_gateway", "degraded", detail, seen)
    return Component("mcp_gateway", "up", seen_at=seen)
