"""Listes lues page par page, avec leur vrai total : une liste coupée doit se voir."""

import math
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from sqlalchemy import RowMapping, Select, func, select
from sqlalchemy.ext.asyncio import AsyncConnection

PAGE_SIZE = 25
MAX_PAGES = 1000


@dataclass(frozen=True, slots=True)
class Page:
    rows: Sequence[RowMapping]
    total: int
    number: int
    size: int

    @property
    def last(self) -> int:
        return max(1, math.ceil(self.total / self.size))

    def public(self, name: str) -> dict[str, Any]:
        """Réponse de l'API, où ``name`` porte les lignes."""
        return {
            name: [dict(row) for row in self.rows],
            "total": self.total,
            "page": self.number,
            "page_size": self.size,
        }


async def read_page(
    connection: AsyncConnection,
    query: Select[*tuple[Any, ...]],
    number: int = 1,
    size: int = PAGE_SIZE,
) -> Page:
    """Page demandée, ou la dernière si la liste a raccourci entre-temps."""
    counted = select(func.count()).select_from(query.order_by(None).subquery())
    total = await connection.scalar(counted) or 0
    number = min(number, max(1, math.ceil(total / size)))
    rows = await connection.execute(query.limit(size).offset((number - 1) * size))
    return Page(rows.mappings().all(), total, number, size)
