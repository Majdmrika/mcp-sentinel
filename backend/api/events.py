"""Explorateur d'événements : tout vient de Splunk, à travers des filtres."""

from typing import Annotated, Any

from fastapi import APIRouter, Query

from backend.api.security import Splunk, Viewer
from backend.services import activity
from backend.services.activity import MAX_PAGES, PAGE_SIZE, EventFilter

router = APIRouter(prefix="/api/events", tags=["events"])


@router.get("")
async def search(
    _: Viewer, splunk: Splunk, wanted: Annotated[EventFilter, Query()]
) -> dict[str, Any]:
    """Une page d'événements, et la recherche SPL équivalente."""
    found = await activity.events(splunk, wanted)
    return {
        "events": found.events,
        "total": found.total,
        "page_size": PAGE_SIZE,
        "last_page": min(MAX_PAGES, max(1, -(-found.total // PAGE_SIZE))),
        "spl": found.spl,
    }
