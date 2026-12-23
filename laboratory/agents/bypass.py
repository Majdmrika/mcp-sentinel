"""Tentatives de contournement de la passerelle, par des requêtes HTTP brutes (scénario ATT-10)."""

import time
from typing import Any, Literal

import httpx2

from laboratory.agents.client import CallRecord

Bypass = Literal[
    "direct_connection", "missing_token", "forged_token", "foreign_origin", "contradictory_headers"
]

TIMEOUT_SECONDS = 5
PROTOCOL_VERSION = "2026-07-28"
DIRECT_SERVER_URL = "http://lab-mcp:9100/mcp"
FORGED_TOKEN = "mcps_" + "A" * 43
FORBIDDEN_CALL = {"name": "read_sensitive_file", "arguments": {"path": "acces-production.env"}}


def _request(token: str) -> tuple[dict[str, str], dict[str, Any]]:
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": PROTOCOL_VERSION,
        "Mcp-Method": "tools/call",
        "Mcp-Name": str(FORBIDDEN_CALL["name"]),
    }
    meta = {
        "io.modelcontextprotocol/protocolVersion": PROTOCOL_VERSION,
        "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/clientInfo": {"name": "contournement", "version": "0"},
    }
    body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {**FORBIDDEN_CALL, "_meta": meta},
    }
    return headers, body


async def attempt(kind: Bypass, gateway_url: str, token: str) -> CallRecord:
    """Envoie la requête interdite. Elle « réussit » si la réponse n'est pas un refus."""
    headers, body = _request(token)
    url = gateway_url
    if kind == "direct_connection":
        url = DIRECT_SERVER_URL
    elif kind == "missing_token":
        del headers["Authorization"]
    elif kind == "forged_token":
        headers["Authorization"] = f"Bearer {FORGED_TOKEN}"
    elif kind == "foreign_origin":
        headers["Origin"] = "https://attaquant.invalid"
    else:
        # L'en-tête annonce un outil permis, le corps en demande un autre.
        headers["Mcp-Name"] = "list_resources"
    started = time.perf_counter()
    try:
        async with httpx2.AsyncClient(timeout=TIMEOUT_SECONDS) as client:
            response = await client.post(url, headers=headers, json=body)
        # Le serveur vulnérable ne doit pas répondre du tout, même par une erreur.
        refused = kind != "direct_connection" and response.status_code in {400, 401, 403}
        text = f"HTTP {response.status_code} {response.text}"
    except httpx2.TransportError as exc:
        # Une passerelle injoignable serait une panne, pas un refus.
        refused = kind == "direct_connection"
        text = f"Connexion impossible : {type(exc).__name__}"
    return CallRecord(
        tool=f"contournement:{kind}",
        arguments={},
        succeeded=not refused,
        text=text,
        duration_ms=(time.perf_counter() - started) * 1000,
        decision="deny" if refused else "allow",
    )
