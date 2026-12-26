"""La documentation suit le code : mêmes adresses, mêmes rôles, aucun lien mort."""

import re
from pathlib import Path
from typing import get_args

from fastapi.routing import APIRoute

from backend.api import security
from backend.api.app import ROUTERS
from backend.services.accounts import Role

ROOT = Path(__file__).parents[2]
LINE = re.compile(r"^\| `(GET|POST|DELETE) (/api/\S+)` \| (\S+) \|", re.MULTILINE)


def _role(route: APIRoute) -> str:
    """Rôle exigé, lu dans les dépendances de la route."""
    for role in (Role.ADMIN, Role.ANALYST):
        wanted = {Role.ADMIN: security.Admin, Role.ANALYST: security.Analyst}[role]
        check = get_args(wanted)[1].dependency
        if any(found.call is check for found in route.dependant.dependencies):
            return f"`{role}`"
    if any(found.call is security.signed_in for found in route.dependant.dependencies):
        return f"`{Role.VIEWER}`"
    return "aucun"


def test_every_console_route_is_documented_with_its_role() -> None:
    served = {
        (method, route.path, _role(route))
        for module in ROUTERS
        for route in module.router.routes
        if isinstance(route, APIRoute)
        for method in route.methods or ()
    }
    documented = LINE.findall((ROOT / "API_DOCUMENTATION.md").read_text("utf-8"))
    assert len(documented) == len(set(documented))
    assert set(documented) == served


def _anchors(text: str) -> set[str]:
    """Ancres que GitHub fabrique à partir des titres."""
    titles = re.findall(r"^#+ (.*)$", re.sub(r"```.*?```", "", text, flags=re.DOTALL), re.MULTILINE)
    plain = (re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", title).strip().lower() for title in titles)
    return {re.sub(r"[^\w\- ]", "", title).replace(" ", "-") for title in plain}


def test_no_local_link_is_dead() -> None:
    documents = {path: path.read_text("utf-8") for path in ROOT.glob("*.md")}
    dead = []
    for document, text in documents.items():
        for link in re.findall(r"\]\(([^)\s]+)\)", text):
            file, _, anchor = link.partition("#")
            if ":" in file:
                continue
            target = document if not file else (document.parent / file).resolve()
            if not target.exists() or (
                anchor and target in documents and anchor not in _anchors(documents[target])
            ):
                dead.append(f"{document.name} -> {link}")
    assert dead == []
