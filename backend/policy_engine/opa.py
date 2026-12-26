"""Client d'Open Policy Agent, le service qui dit qui a le droit de faire quoi.

Refus par défaut : une réponse absente, tardive, mal formée ou inconnue lève une erreur, que la
passerelle traduit en refus. Aucune décision n'est gardée en mémoire ni devinée.
"""

import hashlib
import json
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import asdict, dataclass
from typing import Any, Self

import anyio
import httpx2
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from backend.core.verdicts import Decision, Operation, Reason, Sensitivity

TIMEOUT_SECONDS = 2.0
KEEPALIVE_SECONDS = 1.0

# Seuls motifs qu'OPA peut donner. Tout autre texte est une réponse inconnue, donc un refus.
REFUSALS = frozenset(
    {
        Reason.UNKNOWN_AGENT,
        Reason.UNKNOWN_USER,
        Reason.USER_NOT_PERMITTED,
        Reason.INVALID_REQUEST,
        Reason.FORBIDDEN_OPERATION,
        Reason.TOOL_NOT_PERMITTED,
        Reason.RESOURCE_NOT_PERMITTED,
        Reason.CLEARANCE_TOO_LOW,
        Reason.NO_MATCHING_RULE,
    }
)
REASONS = {
    Decision.ALLOW: frozenset({Reason.PERMITTED}),
    Decision.REQUIRE_APPROVAL: frozenset({Reason.APPROVAL_REQUIRED}),
    Decision.DENY: REFUSALS,
}


class PolicyUnavailableError(Exception):
    """OPA n'a pas donné de réponse utilisable."""


@dataclass(frozen=True, slots=True)
class Question:
    """Appel à juger, établi par la passerelle à partir de l'inventaire des outils."""

    tool: str
    operation: Operation
    sensitivity: Sensitivity
    resource: str | None


class _Reply(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Answer(_Reply):
    decision: Decision
    reason: Reason
    # Le droit refusé appartient à un autre rôle : indice d'élévation de privilèges.
    reserved: bool

    @model_validator(mode="after")
    def _is_known(self) -> Self:
        if self.reason not in REASONS[self.decision]:
            raise ValueError(f"motif inattendu pour {self.decision} : {self.reason}")
        return self


class Access(_Reply):
    """Ce qu'un agent peut utiliser pour un utilisateur."""

    reason: Reason
    tools: frozenset[str]
    requests_per_minute: int = Field(ge=0, le=600)

    @model_validator(mode="after")
    def _is_known(self) -> Self:
        if self.reason not in REFUSALS | {Reason.PERMITTED}:
            raise ValueError(f"motif inattendu : {self.reason}")
        return self


class AgentRights(BaseModel):
    role: str
    users: tuple[str, ...]


class Permission(BaseModel):
    tool: str
    operation: Operation
    resources: tuple[str, ...] = ()


class Role(BaseModel):
    permissions: tuple[Permission, ...]


class Rights(BaseModel):
    """Partie des droits utile à l'administration. Seul OPA décide."""

    agents: dict[str, AgentRights]
    roles: dict[str, Role]


@dataclass(frozen=True, slots=True)
class Rules:
    """Règles qu'OPA applique en ce moment, telles qu'il les montre."""

    # Texte de chaque module Rego, et droits en JSON.
    content: dict[str, str]
    rights: Rights

    @property
    def fingerprint(self) -> str:
        return hashlib.sha256(json.dumps(self.content, sort_keys=True).encode()).hexdigest()

    @property
    def policy_id(self) -> str:
        return f"opa:{self.fingerprint[:12]}"


@dataclass(frozen=True, slots=True)
class Consultation:
    rules: Rules
    access: Access
    # Absente quand aucun appel n'était à juger.
    answer: Answer | None = None


class PolicyEngine:
    def __init__(
        self,
        url: str,
        timeout: float = TIMEOUT_SECONDS,
        transport: httpx2.AsyncBaseTransport | None = None,
    ) -> None:
        self._timeout = timeout
        # Un appel pose cinq questions : elles partagent leurs connexions. Gardées moins longtemps
        # qu'OPA ne met à redémarrer, elles ne survivent pas à un arrêt.
        self._client = httpx2.AsyncClient(
            base_url=url,
            timeout=timeout,
            transport=transport,
            trust_env=False,
            limits=httpx2.Limits(keepalive_expiry=KEEPALIVE_SECONDS),
        )

    async def close(self) -> None:
        await self._client.aclose()

    async def consult(
        self, agent_id: str, user_id: str, question: Question | None = None
    ) -> Consultation:
        """Droits de l'agent, avis sur l'appel et règles en vigueur, demandés en même temps."""
        who = {"agent": agent_id, "user": user_id}
        results: dict[str, Any] = {}

        async def keep(name: str, request: Callable[[], Awaitable[Any]]) -> None:
            results[name] = await request()

        async with self._within_time(), anyio.create_task_group() as group:
            group.start_soon(keep, "rules", self._rules)
            group.start_soon(keep, "access", lambda: self._ask("access", who, Access))
            if question is not None:
                call = who | asdict(question)
                group.start_soon(keep, "answer", lambda: self._ask("decision", call, Answer))
        return Consultation(**results)

    async def rules(self) -> Rules:
        async with self._within_time():
            return await self._rules()

    @asynccontextmanager
    async def _within_time(self) -> AsyncIterator[None]:
        try:
            with anyio.fail_after(self._timeout):
                yield
        except TimeoutError as exc:
            raise PolicyUnavailableError(f"aucune réponse en {self._timeout:g} s") from exc
        except ExceptionGroup as group:
            raise PolicyUnavailableError(str(_first(group))) from group

    async def _rules(self) -> Rules:
        """Lit les règles en vigueur et vérifie que personne ne peut les changer par l'API."""
        # Page interdite par system/authz.rego, un module qu'OPA ne montre pas dans sa liste.
        if (await self._send("GET", "/v1/config")).status_code != 401:
            raise PolicyUnavailableError("l'API d'OPA n'est pas protégée")
        modules = await self._result("GET", "/v1/policies")
        rights = await self._result("GET", "/v1/data/mcp_sentinel/rights")
        try:
            content = {str(module["id"]): str(module["raw"]) for module in modules}
            content["rights"] = json.dumps(rights, ensure_ascii=False, indent=2, sort_keys=True)
            return Rules(content, Rights.model_validate(rights))
        except (TypeError, KeyError, ValidationError) as exc:
            raise PolicyUnavailableError("règles illisibles") from exc

    async def _ask[T: _Reply](self, name: str, facts: dict[str, Any], reply: type[T]) -> T:
        path = f"/v1/data/mcp_sentinel/authz/{name}"
        result = await self._result("POST", path, {"input": facts})
        try:
            return reply.model_validate(result)
        except ValidationError as exc:
            raise PolicyUnavailableError(f"réponse inconnue à « {name} »") from exc

    async def _result(self, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
        response = await self._send(method, path, body)
        if response.status_code != 200:
            raise PolicyUnavailableError(f"{path} : code {response.status_code}")
        try:
            document = response.json()
        except ValueError as exc:
            raise PolicyUnavailableError(f"{path} : réponse illisible") from exc
        # OPA répond « {} » avec le code 200 quand la règle demandée n'existe pas.
        if not isinstance(document, dict) or "result" not in document:
            raise PolicyUnavailableError(f"{path} : aucune décision")
        return document["result"]

    async def _send(
        self, method: str, path: str, body: dict[str, Any] | None = None
    ) -> httpx2.Response:
        try:
            return await self._client.request(method, path, json=body)
        except httpx2.HTTPError as exc:
            raise PolicyUnavailableError(f"liaison impossible : {type(exc).__name__}") from exc


def _first(error: Exception) -> Exception:
    while isinstance(error, ExceptionGroup):
        error = error.exceptions[0]
    return error
