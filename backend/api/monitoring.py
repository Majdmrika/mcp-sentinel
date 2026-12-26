"""Surveillance MCP : la passerelle, les agents, le serveur protégé et ses outils."""

from typing import Any

import httpx2
from fastapi import APIRouter, Request
from sqlalchemy import func, select

from backend.api.security import Engine, Policies, Splunk, Viewer
from backend.database.models import AgentToken
from backend.gateway.catalog import Catalog
from backend.policy_engine.opa import PolicyUnavailableError
from backend.services import activity, governance
from backend.services.activity import Period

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
