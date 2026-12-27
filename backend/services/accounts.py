"""Comptes de la console et leurs sessions.

Un compte est créé, réinitialisé ou désactivé par la commande d'administration seulement : le rôle
PostgreSQL de la console ne peut pas écrire dans cette table (migration 0010). Les mots de passe
sont tirés au hasard, affichés une fois, et seule leur empreinte est conservée.
"""

import asyncio
import base64
import hashlib
import hmac
import secrets
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import timedelta
from enum import StrEnum
from uuid import UUID, uuid4

from sqlalchemy import RowMapping, delete, func, insert, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncConnection

from backend.database.models import ConsoleSession, ConsoleUser
from backend.gateway.events import EventType, SecurityEvent
from backend.gateway.journal import append

# Recommandation de l'OWASP pour scrypt : N=2^15, r=8, p=3, soit 32 Mo par calcul.
COST, BLOCK, PARALLEL = 2**15, 8, 3
MAX_MEMORY = 64 * 1024 * 1024
# Sans les caractères qui se confondent : 0 et O, 1, l et I.
ALPHABET = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"

IDLE_LIMIT = timedelta(minutes=30)
SESSION_LIMIT = timedelta(hours=10)


class Role(StrEnum):
    VIEWER = "viewer"
    ANALYST = "analyst"
    ADMIN = "admin"


RANK = {Role.VIEWER: 0, Role.ANALYST: 1, Role.ADMIN: 2}


class AccountError(Exception):
    """Demande impossible ; le message est destiné à l'opérateur."""


@dataclass(frozen=True, slots=True)
class Person:
    """Personne connectée. Son nom vient de la session, jamais de ce que le navigateur envoie."""

    user_id: UUID
    name: str
    role: Role

    def may(self, role: Role) -> bool:
        return RANK[self.role] >= RANK[role]


@dataclass(frozen=True, slots=True)
class Attempt:
    """Essai de connexion. ``refusal`` est destiné au journal, jamais à la personne qui essaie."""

    # Nom du compte, seulement s'il existe : un nom inconnu peut être un mot de passe mal placé.
    account: str | None
    person: Person | None = None
    refusal: str | None = None


def new_password() -> str:
    """Quatre groupes de cinq caractères, soit plus de 110 bits de hasard."""
    return "-".join("".join(secrets.choice(ALPHABET) for _ in range(5)) for _ in range(4))


def _derive(password: str, salt: bytes, cost: int, block: int, parallel: int) -> bytes:
    return hashlib.scrypt(
        password.encode(), salt=salt, n=cost, r=block, p=parallel, maxmem=MAX_MEMORY, dklen=32
    )


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    derived = _derive(password, salt, COST, BLOCK, PARALLEL)
    encoded = (base64.b64encode(part).decode() for part in (salt, derived))
    return "$".join(("scrypt", str(COST), str(BLOCK), str(PARALLEL), *encoded))


def matches(password: str, stored: str) -> bool:
    _, cost, block, parallel, salt, expected = stored.split("$")
    derived = _derive(password, base64.b64decode(salt), int(cost), int(block), int(parallel))
    return hmac.compare_digest(derived, base64.b64decode(expected))


# Un compte inconnu coûte le même calcul qu'un compte connu : le délai ne dit pas s'il existe.
_NOBODY = hash_password(secrets.token_urlsafe(32))
# Chaque calcul occupe 32 Mo : deux à la fois au plus.
_calculations = ThreadPoolExecutor(max_workers=2, thread_name_prefix="scrypt")


def _fingerprint(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


async def verify(connection: AsyncConnection, name: str, password: str) -> Attempt:
    """La personne, si le compte existe, est actif, et que le mot de passe est le bon."""
    found = (
        await connection.execute(
            select(
                ConsoleUser.user_id,
                ConsoleUser.name,
                ConsoleUser.role,
                ConsoleUser.password_hash,
                ConsoleUser.disabled_at,
            ).where(ConsoleUser.name == name)
        )
    ).one_or_none()
    right = await asyncio.get_running_loop().run_in_executor(
        _calculations, matches, password, found.password_hash if found else _NOBODY
    )
    if found is None:
        return Attempt(None, refusal="compte inconnu")
    if not right:
        return Attempt(found.name, refusal="mot de passe incorrect")
    if found.disabled_at is not None:
        return Attempt(found.name, refusal="compte désactivé")
    return Attempt(found.name, Person(found.user_id, found.name, Role(found.role)))


async def known_name(connection: AsyncConnection, name: str) -> str | None:
    """Ce nom s'il désigne un compte, en service ou non."""
    found: str | None = await connection.scalar(
        select(ConsoleUser.name).where(ConsoleUser.name == name.casefold())
    )
    return found


async def open_session(connection: AsyncConnection, person: Person) -> str:
    """Crée une session et rend son jeton. La base n'en garde que l'empreinte."""
    token = secrets.token_urlsafe(32)
    await connection.execute(delete(ConsoleSession).where(ConsoleSession.expires_at <= func.now()))
    await connection.execute(
        insert(ConsoleSession)
        .values(
            session_id=uuid4(),
            token_hash=_fingerprint(token),
            user_id=person.user_id,
            expires_at=func.now() + SESSION_LIMIT,
        )
        .inline()
    )
    return token


async def person_of(
    connection: AsyncConnection, token: str, *, background: bool = False
) -> Person | None:
    """Personne de cette session. ``None`` si elle est finie, inactive, ou le compte désactivé.

    Une demande d'arrière-plan ne prolonge pas la session : un écran oublié finit par se fermer.
    """
    person = (ConsoleUser.user_id, ConsoleUser.name, ConsoleUser.role)
    valid = (
        ConsoleSession.token_hash == _fingerprint(token),
        ConsoleSession.expires_at > func.now(),
        ConsoleSession.last_seen_at > func.now() - IDLE_LIMIT,
        ConsoleSession.user_id == ConsoleUser.user_id,
        ConsoleUser.disabled_at.is_(None),
    )
    if background:
        found = (await connection.execute(select(*person).where(*valid))).one_or_none()
    else:
        seen = update(ConsoleSession).where(*valid).values(last_seen_at=func.now())
        found = (await connection.execute(seen.returning(*person))).one_or_none()
    return Person(found.user_id, found.name, Role(found.role)) if found else None


async def close_session(connection: AsyncConnection, token: str) -> None:
    await connection.execute(
        delete(ConsoleSession).where(ConsoleSession.token_hash == _fingerprint(token))
    )


# --- Commandes d'administration, avec le rôle propriétaire de la base ---


async def create(
    connection: AsyncConnection, name: str, role: Role, operator: str, environment: str
) -> str:
    """Crée un compte et rend son mot de passe, à remettre une seule fois."""
    password = new_password()
    values = {
        "user_id": uuid4(),
        "name": name,
        "role": role,
        "password_hash": hash_password(password),
        "created_by": operator,
    }
    try:
        await connection.execute(insert(ConsoleUser).values(values))
    except IntegrityError as error:
        raise AccountError(f"compte {name!r} refusé : nom déjà pris ou invalide") from error
    await _record(connection, name, f"compte créé, rôle {role}", operator, environment)
    return password


async def reset(connection: AsyncConnection, name: str, operator: str, environment: str) -> str:
    """Donne un nouveau mot de passe et ferme les sessions ouvertes."""
    password = new_password()
    await _change(connection, name, password_hash=hash_password(password))
    await _record(connection, name, "nouveau mot de passe", operator, environment)
    return password


async def set_active(
    connection: AsyncConnection, name: str, active: bool, operator: str, environment: str
) -> None:
    await _change(connection, name, disabled_at=None if active else func.now())
    text = "compte réactivé" if active else "compte désactivé"
    await _record(connection, name, text, operator, environment)


async def _change(connection: AsyncConnection, name: str, **values: object) -> None:
    user_id = await connection.scalar(
        update(ConsoleUser)
        .where(ConsoleUser.name == name)
        .values(**values)
        .returning(ConsoleUser.user_id)
    )
    if user_id is None:
        raise AccountError(f"compte inconnu : {name}")
    await connection.execute(delete(ConsoleSession).where(ConsoleSession.user_id == user_id))


async def listing(connection: AsyncConnection) -> Sequence[RowMapping]:
    last_seen = (
        select(func.max(ConsoleSession.last_seen_at))
        .where(ConsoleSession.user_id == ConsoleUser.user_id)
        .scalar_subquery()
    )
    query = select(
        ConsoleUser.name,
        ConsoleUser.role,
        ConsoleUser.created_at,
        ConsoleUser.created_by,
        ConsoleUser.disabled_at,
        last_seen.label("last_seen_at"),
    )
    return (await connection.execute(query.order_by(ConsoleUser.name))).mappings().all()


async def sessions(connection: AsyncConnection, token: str) -> Sequence[RowMapping]:
    """Sessions ouvertes, sans leur jeton ni son empreinte. ``current`` : celle de ce jeton."""
    query = (
        select(
            ConsoleUser.name,
            ConsoleSession.created_at,
            ConsoleSession.last_seen_at,
            ConsoleSession.expires_at,
            (ConsoleSession.token_hash == _fingerprint(token)).label("current"),
        )
        .join(ConsoleUser, ConsoleUser.user_id == ConsoleSession.user_id)
        .where(
            ConsoleSession.expires_at > func.now(),
            ConsoleSession.last_seen_at > func.now() - IDLE_LIMIT,
        )
        .order_by(ConsoleSession.last_seen_at.desc())
    )
    return (await connection.execute(query)).mappings().all()


async def _record(
    connection: AsyncConnection, name: str, text: str, operator: str, environment: str
) -> None:
    await append(
        connection,
        SecurityEvent(
            event_type=EventType.CONSOLE_ACCOUNT_CHANGED,
            source_component="gateway_admin",
            environment=environment,
            severity="medium",
            console_user=name,
            operator=operator,
            reason=text,
        ),
    )
