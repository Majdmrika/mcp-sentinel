"""Listes lues page par page, avec leur vrai total : une liste coupée doit se voir."""

import math
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Annotated, Any, Literal

from pydantic import StringConstraints
from sqlalchemy import ColumnElement, RowMapping, Select, func, select
from sqlalchemy.ext.asyncio import AsyncConnection

PAGE_SIZE = 25
MAX_PAGES = 1000

# Filtre tapé par une personne : lettres, chiffres et quelques signes. Ni guillemet, ni barre, ni
# accent grave, ni crochet, ni * : aucun n'a de sens dans une recherche, en SPL comme en SQL.
Word = Annotated[str, StringConstraints(strip_whitespace=True, pattern=r"^[\w.:/@' -]{1,120}$")]
Order = Literal["asc", "desc"]


def ordered(column: ColumnElement[Any], order: Order) -> ColumnElement[Any]:
    """Tri demandé. Une valeur absente vient toujours en dernier."""
    return (column.asc() if order == "asc" else column.desc()).nulls_last()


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
