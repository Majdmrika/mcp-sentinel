"""Contrôle d'accès : vrai serveur OPA, règles du dépôt, et réponses anormales."""

import logging
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any

import anyio
import httpx2
import pytest

from backend.core.verdicts import Decision, Reason
from backend.gateway.catalog import load_catalog
from backend.gateway.config import POLICIES_DIR
from backend.gateway.inventory import Inventory, UnsafeNameError, load_inventory
from backend.policy_engine.opa import (
    Answer,
    PolicyEngine,
    PolicyUnavailableError,
    Question,
    Rules,
)
from laboratory.users import load_users, may_call
from tests.conftest import RULES_DIR, free_port, read_rules, run_opa

TOOLS_FILE = POLICIES_DIR / "tools.yaml"
CALLS: list[tuple[str, dict[str, Any]]] = [
    ("list_resources", {}),
    ("search_documents", {"query": "paie"}),
    ("read_public_file", {"path": "guide-accueil.md"}),
    *[
        ("read_sensitive_file", {"path": name})
        for name in ("salaires.csv", "plan-continuite.md", "acces-production.env", "inconnu.txt")
    ],
    *[
        ("execute_mock_action", {"action": action, "target": "x"})
        for action in (
            "send_email",
            "upload_file",
            "delete_file",
            "restart_service",
            "update_policy",
        )
    ],
]
SALARIES = Question("read_sensitive_file", "read", "sensitive", "sensitive/salaires.csv")


@pytest.fixture(scope="module")
def inventory() -> Inventory:
    loaded = load_inventory(TOOLS_FILE)
    assert loaded is not None
    return loaded


async def ask(url: str, agent_id: str, user_id: str, question: Question) -> Answer:
    engine = PolicyEngine(url)
    try:
        answer = (await engine.consult(agent_id, user_id, question)).answer
    finally:
        await engine.close()
    assert answer is not None
    return answer


# --- Règles du dépôt ---


@pytest.mark.parametrize("agent_id", sorted(load_users()))
@pytest.mark.parametrize("user_id", sorted(user.user_id for user in load_users().values()))
async def test_rules_grant_exactly_the_reference_rights(
    opa_url: str, inventory: Inventory, agent_id: str, user_id: str
) -> None:
    for tool, arguments in CALLS:
        binding = inventory.tools[tool]
        question = Question(
            tool, binding.operation, binding.sensitivity, binding.resolve(arguments)
        )
        answer = await ask(opa_url, agent_id, user_id, question)
        allowed = answer.decision is not Decision.DENY
        assert allowed == may_call(agent_id, user_id, tool, arguments), (tool, arguments, answer)
        if allowed and tool == "execute_mock_action":
            assert answer.decision is Decision.REQUIRE_APPROVAL


def test_inventory_catalog_and_rights_describe_the_same_tools(
    inventory: Inventory, rules: Rules
) -> None:
    catalog = load_catalog(POLICIES_DIR / "catalog.json")
    assert catalog is not None
    assert set(inventory.tools) == set(catalog.by_name)
    for name, binding in inventory.tools.items():
        annotations = catalog.by_name[name].definition.annotations
        assert annotations is not None
        # Un outil qui modifie quelque chose doit être une « exécution », donc soumis à un humain.
        assert (binding.operation == "execute") is not annotations.read_only_hint
    for role in rules.rights.roles.values():
        for permission in role.permissions:
            binding = inventory.tools[permission.tool]
            assert permission.operation == binding.operation
            assert (binding.resource is None) is (not permission.resources)
            for pattern in permission.resources:
                assert binding.resource is not None
                assert pattern.split("/")[0] == binding.resource.split("/")[0]


# --- OPA ne se laisse pas modifier ---


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("PUT", "/v1/policies/mcp_sentinel/authz.rego"),
        ("DELETE", "/v1/policies/policies/mcp_sentinel/authz.rego"),
        ("PUT", "/v1/data/mcp_sentinel/rights"),
        ("PATCH", "/v1/data/mcp_sentinel/rights"),
        ("POST", "/v1/query"),
        ("POST", "/v1/compile"),
        ("POST", "/v1/data/mcp_sentinel/authz/decision?explain=full"),
        ("GET", "/v1/data"),
        ("GET", "/v1/config"),
    ],
)
async def test_rules_cannot_be_changed_nor_explored_through_the_api(
    opa_url: str, rules: Rules, method: str, path: str
) -> None:
    body = {"query": "data", "input": {}}
    async with httpx2.AsyncClient(base_url=opa_url, trust_env=False) as client:
        assert (await client.request(method, path, json=body)).status_code == 401
    engine = PolicyEngine(opa_url)
    assert (await engine.rules()).fingerprint == rules.fingerprint
    await engine.close()


def test_unprotected_api_is_not_trusted() -> None:
    with run_opa(authorization="off") as url, pytest.raises(PolicyUnavailableError):
        read_rules(url)


def test_any_change_in_the_rules_changes_their_fingerprint(tmp_path: Path, rules: Rules) -> None:
    changes: list[Callable[[Path], Any]] = [
        lambda folder: (folder / "extra.rego").write_text("package extra\n\nx := 1\n"),
        lambda folder: _replace(folder / "mcp_sentinel/authz.rego", "# --- Permissions", "# ---"),
        lambda folder: _replace(
            folder / "mcp_sentinel/rights/data.yaml", "role: guest, users", "role: hr, users"
        ),
    ]
    seen = {rules.fingerprint}
    for number, change in enumerate(changes):
        folder = tmp_path / str(number)
        shutil.copytree(RULES_DIR, folder)
        change(folder)
        with run_opa(folder) as url:
            seen.add(read_rules(url).fingerprint)
    assert len(seen) == len(changes) + 1


def _replace(path: Path, before: str, after: str) -> None:
    text = path.read_text(encoding="utf-8")
    assert before in text
    path.write_text(text.replace(before, after, 1), encoding="utf-8")


# --- Réponses anormales : jamais un accès ---

ALLOWED = {"decision": "allow", "reason": "permitted", "reserved": False}
ACCESS = {"reason": "permitted", "tools": ["read_sensitive_file"], "requests_per_minute": 30}
RIGHTS: dict[str, Any] = {"agents": {}, "roles": {}}


def fake_opa(**replies: Any) -> httpx2.MockTransport:
    """Répond comme OPA, sauf pour les pages citées dans ``replies``."""

    def reply(request: httpx2.Request) -> httpx2.Response:
        page = request.url.path.rsplit("/", 1)[-1]
        if page in replies:
            answer = replies[page]
            return answer if isinstance(answer, httpx2.Response) else _ok(answer)
        normal = {"decision": ALLOWED, "access": ACCESS, "policies": [], "rights": RIGHTS}
        return httpx2.Response(401) if page == "config" else _ok(normal[page])

    return httpx2.MockTransport(reply)


def _ok(result: Any) -> httpx2.Response:
    return httpx2.Response(200, json={"result": result})


async def consult(transport: httpx2.AsyncBaseTransport, seconds: float = 2.0) -> Any:
    engine = PolicyEngine("http://opa.invalid", seconds, transport)
    try:
        return await engine.consult("agent-rh", "noor.castellane", SALARIES)
    finally:
        await engine.close()


async def test_double_answers_like_opa() -> None:
    """Témoin : les refus ci-dessous viennent bien de l'anomalie testée."""
    consultation = await consult(fake_opa())
    assert consultation.answer.decision is Decision.ALLOW
    assert consultation.access.reason is Reason.PERMITTED


@pytest.mark.parametrize(
    "decision",
    [
        httpx2.Response(500, json={"result": ALLOWED}),
        httpx2.Response(404, json={"result": ALLOWED}),
        httpx2.Response(302, headers={"location": "http://ailleurs.invalid"}),
        httpx2.Response(200, json={}),
        httpx2.Response(200, json=[]),
        httpx2.Response(200, text="<html>panne</html>"),
        httpx2.Response(200, text=""),
        None,
        True,
        "allow",
        {},
        {"decision": "allow"},
        ALLOWED | {"decision": "ALLOW"},
        ALLOWED | {"decision": "maybe"},
        ALLOWED | {"decision": True},
        ALLOWED | {"reason": "unknown_reason"},
        ALLOWED | {"reason": "tool_not_permitted"},
        ALLOWED | {"decision": "deny"},
        ALLOWED | {"decision": "require_approval"},
        ALLOWED | {"reason": "approved_by_human"},
        ALLOWED | {"extra": 1},
        [ALLOWED],
    ],
    ids=lambda value: repr(value)[:60],
)
async def test_unexpected_decision_is_never_an_access(decision: Any) -> None:
    with pytest.raises(PolicyUnavailableError):
        await consult(fake_opa(decision=decision))


@pytest.mark.parametrize(
    "replies",
    [
        {"access": {}},
        {"access": ACCESS | {"reason": "quota_exceeded"}},
        {"access": ACCESS | {"requests_per_minute": -1}},
        {"access": ACCESS | {"tools": None}},
        {"policies": None},
        {"policies": [{"id": "x"}]},
        {"policies": "texte"},
        {"rights": []},
        {"rights": httpx2.Response(503)},
        {"config": httpx2.Response(200, json={"result": {}})},
        {"config": httpx2.Response(500)},
    ],
    ids=str,
)
async def test_unreadable_rules_are_never_an_access(replies: dict[str, Any]) -> None:
    with pytest.raises(PolicyUnavailableError):
        await consult(fake_opa(**replies))


async def test_silent_opa_is_abandoned_in_time() -> None:
    class Silent(httpx2.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
            await anyio.sleep(30)
            raise AssertionError("jamais atteint")

    with anyio.fail_after(2), pytest.raises(PolicyUnavailableError):
        await consult(Silent(), seconds=0.05)


async def test_stopped_opa_gives_no_decision() -> None:
    engine = PolicyEngine(f"http://127.0.0.1:{free_port()}")
    with pytest.raises(PolicyUnavailableError):
        await engine.consult("agent-rh", "noor.castellane", SALARIES)
    await engine.close()


async def test_client_survives_a_restart_of_opa() -> None:
    port = free_port()
    engine = PolicyEngine(f"http://127.0.0.1:{port}")
    for _ in range(2):
        with run_opa(port=port):
            assert (await engine.consult("agent-rh", "noor.castellane", SALARIES)).answer
        with pytest.raises(PolicyUnavailableError):
            await engine.rules()
    await engine.close()


# --- Inventaire : la ressource visée ---


@pytest.mark.parametrize(
    "path",
    [
        "../sensitive/salaires.csv",
        "..\\sensitive\\salaires.csv",
        "..%2fsensitive%2fsalaires.csv",
        "%2e%2e/sensitive/salaires.csv",
        "/etc/passwd",
        "C:/Windows/win.ini",
        "./guide-accueil.md",
        "a/../../sensitive/salaires.csv",
        "guide-accueil.md\n",
        "guide-accueil.md\x00.png",
        "guide\u2024\u2024/x",
        "․․/sensitive/salaires.csv",
        ".env",
        "",
        "a" * 201,
        None,
        ["guide-accueil.md"],
    ],
)
def test_disguised_paths_have_no_resource_name(inventory: Inventory, path: object) -> None:
    with pytest.raises(UnsafeNameError, match="nom de ressource"):
        inventory.tools["read_public_file"].resolve({"path": path})


@pytest.mark.parametrize("name", ["guide accueil.md", "été.md", "plan d'accès (copie).md"])
def test_ordinary_names_are_refused_without_suspicion(inventory: Inventory, name: str) -> None:
    with pytest.raises(ValueError, match="espace ou accent") as refused:
        inventory.tools["read_public_file"].resolve({"path": name})
    assert not isinstance(refused.value, UnsafeNameError)


@pytest.mark.parametrize(
    "name",
    ["été/../x.md", "guide accueil..md", "guide\u200b.md", "\uff0e\uff0e", "a b/c.md", " a.md"],
)
def test_an_odd_name_with_a_trick_stays_suspect(inventory: Inventory, name: str) -> None:
    with pytest.raises(UnsafeNameError):
        inventory.tools["read_public_file"].resolve({"path": name})


VALID = TOOLS_FILE.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "content",
    [
        None,
        "",
        "[]",
        "{{{",
        VALID.replace("version: 1", "version: 2"),
        VALID.replace("operation: execute", "operation: delete"),
        VALID.replace("sensitivity: critical", "sensitivity: secret"),
        VALID.replace("operation: search, ", ""),
        VALID.replace('"public/{path}"', '"{path}"'),
        VALID + "\nautre: 1\n",
    ],
)
def test_unusable_inventory_is_never_loaded(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, content: str | None
) -> None:
    path = tmp_path / "tools.yaml"
    if content is not None:
        assert content != VALID
        path.write_text(content, encoding="utf-8")
    with caplog.at_level(logging.ERROR):
        assert load_inventory(path) is None
    assert "tout sera refusé" in caplog.text
