"""Incidents, réponses préparées par l'automatisation et messages à l'analyste.

L'auteur de chaque geste est la personne connectée : le navigateur ne peut pas en donner un autre.
"""

from typing import Annotated, Any

from fastapi import APIRouter, Path, Query, Request, status
from pydantic import BaseModel, ConfigDict, StringConstraints

from backend.api.security import Analyst, Engine, Splunk, Viewer, author
from backend.services import activity, incidents, responses
from backend.services.activity import MAX_CALLS
from backend.services.incidents import IncidentFilter, Priority, Verdict
from backend.services.paging import MAX_PAGES

router = APIRouter(prefix="/api", tags=["incidents"])

Text = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2000)]
Number = Annotated[int, Path(ge=1, le=2**31)]
PageNumber = Annotated[int, Query(ge=1, le=MAX_PAGES)]


class _Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Opening(_Body):
    alert_key: Annotated[str, StringConstraints(min_length=1, max_length=400)]
    reason: Text


class Note(_Body):
    text: Text


class Closing(_Body):
    verdict: Verdict
    summary: Text


class Motive(_Body):
    reason: Text


class Assignment(_Body):
    # Un compte de la console ; le service vérifie qu'il est en service et peut traiter un incident.
    assignee: Annotated[str, StringConstraints(min_length=1, max_length=64)]


class Ranking(_Body):
    priority: Priority


class Reading(_Body):
    # Du plus ancien au plus récent des messages affichés.
    since: int
    up_to: int


# --- Incidents ---


@router.get("/incidents")
async def listing(
    _: Viewer, engine: Engine, wanted: Annotated[IncidentFilter, Query()]
) -> dict[str, Any]:
    """Incidents ouverts, les plus urgents d'abord ; ou les derniers clos ; ou tous."""
    async with engine.connect() as connection:
        return (await incidents.search(connection, wanted)).public("incidents")


@router.get("/people")
async def people(_: Viewer, engine: Engine) -> list[str]:
    """Personnes à qui un incident peut être confié. Leur nom seulement."""
    async with engine.connect() as connection:
        return await incidents.assignable(connection)


@router.get("/incidents/{number}")
async def detail(_: Viewer, engine: Engine, number: Number) -> dict[str, Any]:
    """Tout ce que l'on sait d'un incident."""
    async with engine.connect() as connection:
        file = await incidents.read(connection, number)
    return {
        "incident": dict(file.incident),
        "alerts": [
            {name: value for name, value in row.items() if name != "splunk_sid"}
            for row in file.alerts
        ],
        "entries": [dict(row) for row in file.entries],
        "responses": [dict(row) for row in file.responses],
        "related": [dict(row) for row in file.related],
    }


@router.get("/incidents/{number}/calls")
async def calls(_: Viewer, engine: Engine, splunk: Splunk, number: Number) -> dict[str, Any]:
    """Appels des sessions en cause, relus dans Splunk : ce qui s'est passé autour des alertes."""
    async with engine.connect() as connection:
        file = await incidents.read(connection, number)
    found, total = await activity.calls_behind(splunk, file.alerts)
    return {"calls": found, "total": total, "limit": MAX_CALLS}


@router.post("/incidents", status_code=status.HTTP_201_CREATED)
async def open_by_hand(
    request: Request, person: Analyst, engine: Engine, body: Opening
) -> dict[str, int]:
    """Ouvre un incident pour une alerte que les critères n'avaient pas retenue."""
    async with engine.begin() as connection:
        number = await incidents.open_by_hand(
            connection,
            body.alert_key,
            request.app.state.criteria,
            author(request, person),
            incidents.without_secrets(body.reason),
        )
    return {"number": number}


@router.post("/incidents/{number}/take", status_code=status.HTTP_204_NO_CONTENT)
async def take(request: Request, person: Analyst, engine: Engine, number: Number) -> None:
    """Prend l'incident en charge."""
    async with engine.begin() as connection:
        await incidents.take(connection, number, author(request, person))


@router.post("/incidents/{number}/assign", status_code=status.HTTP_204_NO_CONTENT)
async def assign(
    request: Request, person: Analyst, engine: Engine, number: Number, body: Assignment
) -> None:
    """Confie l'incident à quelqu'un d'autre."""
    async with engine.begin() as connection:
        await incidents.assign(connection, number, author(request, person), body.assignee)


@router.post("/incidents/{number}/priority", status_code=status.HTTP_204_NO_CONTENT)
async def prioritize(
    request: Request, person: Analyst, engine: Engine, number: Number, body: Ranking
) -> None:
    """Choisit la priorité, qui ne suivra plus la gravité."""
    async with engine.begin() as connection:
        await incidents.prioritize(connection, number, author(request, person), body.priority)


@router.post("/incidents/{number}/notes", status_code=status.HTTP_204_NO_CONTENT)
async def note(
    request: Request, person: Analyst, engine: Engine, number: Number, body: Note
) -> None:
    """Ajoute une observation. Un secret recopié par mégarde est masqué."""
    async with engine.begin() as connection:
        await incidents.note(connection, number, author(request, person), body.text)


@router.post("/incidents/{number}/close", status_code=status.HTTP_204_NO_CONTENT)
async def close(
    request: Request, person: Analyst, engine: Engine, number: Number, body: Closing
) -> None:
    """Clôt l'incident, avec un verdict et une conclusion."""
    async with engine.begin() as connection:
        await incidents.close(
            connection, number, author(request, person), body.verdict, body.summary
        )


@router.post("/incidents/{number}/reopen", status_code=status.HTTP_204_NO_CONTENT)
async def reopen(
    request: Request, person: Analyst, engine: Engine, number: Number, body: Motive
) -> None:
    """Rouvre un incident clos."""
    async with engine.begin() as connection:
        await incidents.reopen(connection, number, author(request, person), body.reason)


# --- Réponses préparées par l'automatisation ---


@router.get("/responses")
async def prepared(
    _: Viewer, engine: Engine, done: bool = False, page: PageNumber = 1
) -> dict[str, Any]:
    """Réponses qui attendent un accord ; avec ``done``, les dernières traitées."""
    async with engine.connect() as connection:
        found = await responses.listing(connection, waiting=not done, number=page)
        return found.public("responses")


@router.post("/responses/{number}/approve")
async def approve(
    request: Request, person: Analyst, engine: Engine, number: Number, body: Motive
) -> dict[str, str]:
    """Approuve la réponse, ce qui l'exécute aussitôt."""
    async with engine.begin() as connection:
        outcome = await responses.approve(connection, number, author(request, person), body.reason)
    return {"outcome": outcome}


@router.post("/responses/{number}/refuse", status_code=status.HTTP_204_NO_CONTENT)
async def refuse(
    request: Request, person: Analyst, engine: Engine, number: Number, body: Motive
) -> None:
    """Refuse la réponse. Rien n'est exécuté."""
    async with engine.begin() as connection:
        await responses.refuse(connection, number, author(request, person), body.reason)


# --- Messages à l'analyste ---


@router.get("/notifications")
async def messages(_: Viewer, engine: Engine) -> dict[str, Any]:
    """Messages que personne n'a encore lus, les plus récents d'abord."""
    async with engine.connect() as connection:
        return (await responses.notifications(connection)).public("messages")


@router.post("/notifications/read")
async def mark_read(person: Analyst, engine: Engine, body: Reading) -> dict[str, int]:
    """Marque comme lus les messages affichés, et aucun autre."""
    async with engine.begin() as connection:
        read = await responses.mark_read(connection, person.name, body.since, body.up_to)
    return {"read": read}
