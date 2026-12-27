"""Annonces en direct : le nom de ce qui a changé, jamais son contenu.

Le navigateur relit ensuite l'API, qui vérifie ses droits comme pour toute autre demande. Une
session fermée, expirée ou désactivée coupe le flux ; un flux ouvert ne prolonge aucune session.
"""

from collections.abc import AsyncIterable, AsyncIterator
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.sse import EventSourceResponse, ServerSentEvent
from sqlalchemy.exc import SQLAlchemyError

from backend.api.security import Watcher, watching
from backend.services.changes import Changes, Listener

router = APIRouter(prefix="/api/stream", tags=["stream"])

EVENT_STREAM = "text/event-stream"
# Un navigateur n'ouvre que six connexions vers une même adresse : il doit en rester pour l'API.
MAX_STREAMS = 4
CHECK_SECONDS = 10.0
RECONNECT_MILLISECONDS = 3000
# Un navigateur ne transmet pas à la page un événement sans contenu.
NOTHING: list[str] = []


async def listener(request: Request, person: Watcher) -> AsyncIterator[Listener]:
    """Une place parmi les flux de cette personne, rendue dès que le navigateur s'en va."""
    if EVENT_STREAM not in request.headers.get("accept", ""):
        raise HTTPException(status.HTTP_406_NOT_ACCEPTABLE, "cette adresse rend un flux")
    streams: dict[object, int] = request.app.state.streams
    if streams.get(person.user_id, 0) >= MAX_STREAMS:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "trop de fenêtres ouvertes")
    streams[person.user_id] = streams.get(person.user_id, 0) + 1
    changes: Changes = request.app.state.changes
    try:
        async with changes.heard() as heard:
            yield heard
    finally:
        streams[person.user_id] -= 1
        if not streams[person.user_id]:
            del streams[person.user_id]


@router.get("", response_class=EventSourceResponse)
async def announcements(
    request: Request, _: Watcher, heard: Annotated[Listener, Depends(listener)]
) -> AsyncIterable[ServerSentEvent]:
    """Annonce chaque changement par son nom."""
    # « open » existe déjà : le navigateur l'émet lui-même.
    yield ServerSentEvent(event="ready", data=NOTHING, retry=RECONNECT_MILLISECONDS)
    while True:
        names = await heard.next(CHECK_SECONDS)
        try:
            if await watching(request) is None:
                yield ServerSentEvent(event="closed", data=NOTHING)
                return
        except (SQLAlchemyError, OSError):
            # Sans base, rien à annoncer ni à vérifier : le navigateur reviendra de lui-même.
            return
        if names:
            yield ServerSentEvent(event="change", data=names)
