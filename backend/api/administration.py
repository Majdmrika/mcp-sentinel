"""Comptes de la console et sessions ouvertes, en lecture seule.

Un compte se crée, se réinitialise ou se désactive par la commande d'administration : le rôle
PostgreSQL de la console ne pourrait pas le faire, même si son code était détourné.
"""

from typing import Any

from fastapi import APIRouter, Request

from backend.api.security import COOKIE, Admin, Engine
from backend.services import accounts

router = APIRouter(prefix="/api/administration", tags=["administration"])


@router.get("")
async def overview(request: Request, _: Admin, engine: Engine) -> dict[str, Any]:
    """Qui peut entrer, avec quel rôle, et qui est entré."""
    async with engine.connect() as connection:
        people = await accounts.listing(connection)
        opened = await accounts.sessions(connection, request.cookies.get(COOKIE, ""))
    return {
        "accounts": [dict(row) for row in people],
        "sessions": [dict(row) for row in opened],
        "idle_minutes": int(accounts.IDLE_LIMIT.total_seconds() // 60),
        "limit_hours": int(accounts.SESSION_LIMIT.total_seconds() // 3600),
    }
