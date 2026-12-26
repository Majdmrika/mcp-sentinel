"""Console : connexion, droits de chaque rôle, gestes d'un analyste, et ce que la base lui refuse.

PostgreSQL et OPA sont réels, avec le vrai rôle de la console. Splunk et la passerelle sont simulés.
"""

import os
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any
from uuid import uuid4

import httpx2
import pytest
from fastapi import APIRouter, FastAPI
from fastapi.routing import APIRoute
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine

from backend.api.security import BACKGROUND, COOKIE
from backend.core.config import Settings
from backend.database.engine import build_engine
from backend.gateway.admin import _parser, manage_users
from backend.integrations.atlas.catalogue import Catalogue
from backend.policy_engine.opa import Rules
from backend.services.accounts import AccountError, Role
from backend.services.automation import Automation, load_workflows
from tests.console import Browser, Neighbours, console, splunk_event
from tests.integration import test_alerts
from tests.integration.test_alerts import Bench
from tests.integration.test_automation import is_valid, token_for
from tests.integration.test_incidents import desk, grave, receive

database = test_alerts.database
bench = test_alerts.bench

type SignIn = Callable[[Role], Awaitable[Browser]]
OPEN_TO_ALL = {"/api/health/live", "/api/health/ready"}


@pytest.fixture
def neighbours() -> Neighbours:
    return Neighbours()


@pytest.fixture
def console_settings(settings: Settings, opa_url: str) -> Settings:
    password = type(settings.database_password)(os.environ["TEST_CONSOLE_PASSWORD"])
    return settings.model_copy(
        update={"database_user": "sentinel_console", "database_password": password}
    )


@pytest.fixture
async def app(
    bench: Bench, console_settings: Settings, opa_url: str, neighbours: Neighbours
) -> AsyncIterator[FastAPI]:
    async with bench.owner.begin() as connection:
        await connection.execute(
            text(
                "TRUNCATE sentinel.console_users, sentinel.policy_approvals, sentinel.approvals,"
                " sentinel.tool_quarantines CASCADE"
            )
        )
    made = console(console_settings, neighbours, opa_url=opa_url)
    async with made.router.lifespan_context(made):
        yield made


async def users(bench: Bench, *arguments: str) -> str:
    return await manage_users(_parser().parse_args(["users", *arguments]), bench.owner, "test")


async def account(bench: Bench, name: str, role: Role) -> str:
    shown = await users(bench, "create", name, "--role", role, "--by", "essai")
    return shown.strip().rpartition(" ")[2]


@pytest.fixture
def sign_in(bench: Bench, app: FastAPI) -> SignIn:
    async def run(role: Role) -> Browser:
        browser = Browser(app)
        name = f"{role}-{uuid4().hex[:6]}"
        answer = await browser.sign_in(name, await account(bench, name, role))
        assert answer.status_code == 200, answer.text
        assert answer.json()["role"] == role
        return browser

    return run


def routes(app: FastAPI | APIRouter) -> list[tuple[str, str]]:
    """Toutes les routes de l'API, même celles que la documentation ne montrerait pas."""
    found: list[tuple[str, str]] = []
    for route in app.routes:
        if isinstance(route, APIRoute):
            if route.path not in OPEN_TO_ALL:
                found += [(method, route.path) for method in route.methods or ()]
        elif included := getattr(route, "original_router", None):
            found += routes(included)
    return found


async def call(browser: Browser, method: str, path: str) -> httpx2.Response:
    for name in ("number", "alert_id", "approval_id", "tool"):
        path = path.replace(f"{{{name}}}", "1" if name == "number" else str(uuid4()))
    return await browser.http.request(method, path, json={})


# --- Connexion ---


async def test_nothing_is_readable_without_a_session(app: FastAPI) -> None:
    stranger = Browser(app)
    asked = [item for item in routes(app) if item[1] != "/api/session"]
    assert len(asked) > 25
    for method, path in [*asked, ("GET", "/api/session")]:
        answer = await call(stranger, method, path)
        assert (answer.status_code, answer.json()) == (401, {"detail": "connexion requise"}), path


async def test_each_role_can_only_do_its_part(app: FastAPI, sign_in: SignIn) -> None:
    """Une route qui écrit, ajoutée sans rôle, ferait échouer ce test."""
    writing = [item for item in routes(app) if item[0] != "GET" and item[1] != "/api/session"]
    admin_only = {
        "/api/policies/approve",
        "/api/policies/trial",
        "/api/quarantines/{tool}/release",
    }
    read_by_admin = {"/api/administration"}
    viewer, analyst, admin = [await sign_in(role) for role in Role]
    assert admin_only < {path for _, path in writing}
    for method, path in writing:
        refused = {"detail": "votre rôle ne permet pas cette action"}
        assert (await call(viewer, method, path)).json() == refused, path
        assert ((await call(analyst, method, path)).json() == refused) is (path in admin_only), path
        assert (await call(admin, method, path)).json() != refused, path
    for method, path in routes(app):
        if method == "GET":
            for person in (viewer, analyst):
                closed = (await call(person, method, path)).status_code == 403
                assert closed is (path in read_by_admin), path


async def test_session_lives_in_a_cookie_scripts_cannot_read(bench: Bench, app: FastAPI) -> None:
    password = await account(bench, "lou", Role.VIEWER)
    browser = Browser(app)
    answer = await browser.sign_in("lou", password)
    cookie = answer.headers["set-cookie"]
    for expected in ("HttpOnly", "SameSite=strict", "Path=/api", "Max-Age=36000"):
        assert expected in cookie
    token = browser.http.cookies[COOKIE]
    assert token not in answer.text
    # La base n'en garde que l'empreinte.
    ((stored,),) = await bench.rows("SELECT token_hash FROM sentinel.console_sessions")
    assert stored != token
    assert (await browser.get("/api/session")).json()["name"] == "lou"
    # Après la déconnexion, une copie du cookie ne sert plus à rien.
    assert (await browser.http.delete("/api/session")).status_code == 204
    assert await bench.rows("SELECT 1 FROM sentinel.console_sessions") == []
    browser.http.cookies.set(COOKIE, token, domain="testserver.local", path="/api")
    assert (await browser.get("/api/session")).status_code == 401


@pytest.mark.parametrize(
    "change",
    [
        "UPDATE sentinel.console_sessions SET last_seen_at = now() - interval '31 minutes'",
        "UPDATE sentinel.console_sessions SET expires_at = now() - interval '1 second'",
    ],
)
async def test_forgotten_session_ends_by_itself(bench: Bench, sign_in: SignIn, change: str) -> None:
    browser = await sign_in(Role.VIEWER)
    async with bench.owner.begin() as connection:
        await connection.execute(text(change))
    assert (await browser.get("/api/incidents")).status_code == 401


async def test_a_screen_left_alone_does_not_keep_its_session_open(
    bench: Bench, sign_in: SignIn
) -> None:
    browser = await sign_in(Role.VIEWER)
    query = "SELECT now() - last_seen_at < interval '1 minute' FROM sentinel.console_sessions"
    async with bench.owner.begin() as connection:
        change = "UPDATE sentinel.console_sessions SET last_seen_at = now() - interval '20 minutes'"
        await connection.execute(text(change))
    alone = await browser.http.get("/api/notifications", headers={BACKGROUND: "1"})
    assert (alone.status_code, await bench.rows(query)) == (200, [(False,)])
    assert (await browser.get("/api/notifications")).status_code == 200
    assert await bench.rows(query) == [(True,)]


async def test_disabled_or_reset_account_is_out_at_once(bench: Bench, app: FastAPI) -> None:
    password = await account(bench, "lou", Role.ANALYST)
    browser = Browser(app)
    await browser.sign_in("lou", password)
    await users(bench, "disable", "lou", "--by", "essai")
    assert (await browser.get("/api/session")).status_code == 401
    assert (await browser.sign_in("lou", password)).status_code == 401
    await users(bench, "enable", "lou", "--by", "essai")
    assert (await browser.sign_in("lou", password)).status_code == 200
    await users(bench, "reset", "lou", "--by", "essai")
    assert (await browser.get("/api/session")).status_code == 401
    assert (await browser.sign_in("lou", password)).status_code == 401


async def test_refused_login_says_nothing_useful_but_is_reported(
    bench: Bench, app: FastAPI
) -> None:
    await account(bench, "lou", Role.VIEWER)
    browser = Browser(app)
    wrong = await browser.sign_in("lou", "mauvais")
    unknown = await browser.sign_in("mot-de-passe-au-mauvais-endroit", "mauvais")
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json() == {"detail": "nom ou mot de passe incorrect"}
    events = [e for e in await bench.journal() if e["event_type"] == "mcp_console_login_failed"]
    assert [(e.get("console_user"), e["reason"], e["severity"]) for e in events] == [
        ("lou", "mot de passe incorrect", "medium"),
        (None, "compte inconnu", "medium"),
    ]
    assert "mauvais" not in str(events)


async def test_password_guessing_is_slowed_down(bench: Bench, app: FastAPI) -> None:
    password = await account(bench, "lou", Role.VIEWER)
    await account(bench, "sam", Role.VIEWER)
    browser = Browser(app)
    codes = [(await browser.sign_in("Lou", "mauvais")).status_code for _ in range(6)]
    assert codes == [401] * 5 + [429]
    # Même le bon mot de passe attend. Un autre compte n'est pas touché.
    assert (await browser.sign_in("lou", password)).status_code == 429
    assert (await browser.sign_in("sam", "mauvais")).status_code == 401


# --- Gestes refusés : la personne a sa réponse, et Splunk en garde la trace ---


async def refusals(bench: Bench) -> list[dict[str, Any]]:
    return [e for e in await bench.journal() if e["event_type"] == "mcp_console_refused"]


async def test_every_gesture_above_the_role_leaves_a_trace(
    bench: Bench, app: FastAPI, sign_in: SignIn
) -> None:
    """Une route qui refuserait sans trace ferait échouer ce test."""
    writing = [item for item in routes(app) if item[0] != "GET" and item[1] != "/api/session"]
    viewer = await sign_in(Role.VIEWER)
    name = (await viewer.get("/api/session")).json()["name"]
    for method, path in writing:
        assert (await call(viewer, method, path)).status_code == 403
    traces = await refusals(bench)
    assert [trace["console_action"] for trace in traces] == [
        f"{method} {path}" for method, path in writing
    ]
    kept = ("console_user", "reason", "severity", "attack_type", "http_status", "source_component")
    assert {tuple(trace[key] for key in kept) for trace in traces} == {
        (name, "rôle insuffisant", "medium", "privilege_escalation", 403, "console")
    }


async def test_wrong_password_when_approving_the_rules_leaves_a_trace(
    bench: Bench, sign_in: SignIn
) -> None:
    admin = await sign_in(Role.ADMIN)
    name = (await admin.get("/api/session")).json()["name"]
    body = {"fingerprint": "0" * 64, "password": "pas-le-bon", "reason": "motif-tapé"}
    assert (await admin.post("/api/policies/approve", **body)).status_code == 403
    (trace,) = await refusals(bench)
    assert (trace["console_user"], trace["console_action"], trace["reason"], trace["severity"]) == (
        name,
        "POST /api/policies/approve",
        "mot de passe incorrect",
        "high",
    )
    assert "pas-le-bon" not in str(trace)
    assert "motif-tapé" not in str(trace)


async def test_gesture_asked_by_another_page_leaves_a_trace(
    bench: Bench, app: FastAPI, sign_in: SignIn
) -> None:
    analyst = await sign_in(Role.ANALYST)
    name = (await analyst.get("/api/session")).json()["name"]
    asked = [
        (analyst, "/api/incidents", "http://attaquant.example:8080"),
        (Browser(app), "/api/session", 'http://x"><script>'),
        (Browser(app), f"/api/{uuid4()}", None),
        (Browser(app), "/api/<script>", "null"),
    ]
    for browser, path, origin in asked:
        browser.http.headers.pop("Origin")
        headers = {"Origin": origin} if origin else {}
        answer = await browser.http.post(path, json={}, headers=headers)
        assert answer.status_code == 403
    traces = await refusals(bench)
    assert [
        (t.get("console_user"), t["console_action"], t.get("request_origin")) for t in traces
    ] == [
        (name, "POST /api/incidents", "http://attaquant.example:8080"),
        (None, "POST /api/session", "[origine invalide]"),
        (None, "POST /api/[masqué]", None),
        (None, "POST /[nom invalide]", "null"),
    ]
    assert {(t["reason"], t["attack_type"]) for t in traces} == {
        ("origine inattendue", "control_bypass")
    }


async def test_too_many_password_attempts_leave_one_trace(bench: Bench, app: FastAPI) -> None:
    await account(bench, "lou", Role.VIEWER)
    browser = Browser(app)
    for name in ("Lou", "mot-de-passe-au-mauvais-endroit"):
        codes = [(await browser.sign_in(name, "mauvais")).status_code for _ in range(8)]
        assert codes == [401] * 5 + [429] * 3
    traces = await refusals(bench)
    assert [(t.get("console_user"), t["reason"], t["http_status"]) for t in traces] == [
        ("lou", "trop d'essais", 429),
        (None, "trop d'essais", 429),
    ]
    assert "mauvais" not in str(traces)


async def test_repeated_refusals_cannot_flood_the_journal(
    bench: Bench, app: FastAPI, sign_in: SignIn
) -> None:
    viewer, other = await sign_in(Role.VIEWER), await sign_in(Role.VIEWER)
    for _ in range(60):
        assert (await viewer.post("/api/incidents")).status_code == 403
    assert len(await refusals(bench)) == 20
    # Le bruit d'un compte ne cache pas les refus d'un autre.
    await other.post("/api/incidents")
    assert len(await refusals(bench)) == 21


@pytest.mark.parametrize("name", ["Lou", "l", "lou lou", "lou;drop", "é"])
async def test_account_name_is_plain(bench: Bench, app: FastAPI, name: str) -> None:
    with pytest.raises(AccountError, match="refusé"):
        await account(bench, name, Role.VIEWER)


# --- Ce que PostgreSQL refuse à la console, même si son code était détourné ---


@pytest.fixture
async def as_console(bench: Bench, console_settings: Settings) -> AsyncIterator[AsyncEngine]:
    engine = build_engine(console_settings)
    yield engine
    await engine.dispose()


@pytest.mark.parametrize(
    "sql",
    [
        "INSERT INTO sentinel.console_users (user_id, name, role, password_hash, created_by)"
        " VALUES (gen_random_uuid(), 'intrus', 'admin', 'x', 'x')",
        "UPDATE sentinel.console_users SET role = 'admin'",
        "UPDATE sentinel.console_users SET password_hash = 'x'",
        "UPDATE sentinel.console_sessions SET expires_at = now() + interval '1 year'",
        "INSERT INTO sentinel.agent_tokens (token_id, token_hash, agent_id, label, audience,"
        " expires_at) VALUES (gen_random_uuid(), 'x', 'x', 'x', 'x', now())",
        "UPDATE sentinel.agent_tokens SET expires_at = now() + interval '1 year'",
        "SELECT token_hash FROM sentinel.agent_tokens",
        "DELETE FROM sentinel.incident_entries",
        "UPDATE sentinel.incident_entries SET text = 'rien'",
        "DELETE FROM sentinel.event_outbox",
        "UPDATE sentinel.event_outbox SET payload = '{}'",
        "DELETE FROM sentinel.splunk_alerts",
        "UPDATE sentinel.policy_approvals SET approved_by = 'x'",
        "UPDATE sentinel.approvals SET used_at = NULL",
    ],
)
async def test_console_role_cannot(as_console: AsyncEngine, sql: str) -> None:
    async with as_console.connect() as connection:
        with pytest.raises(DBAPIError, match="permission denied"):
            await connection.execute(text(sql))


async def test_revoked_token_cannot_come_back(bench: Bench, as_console: AsyncEngine) -> None:
    await token_for(bench, "agent-rh")
    async with as_console.begin() as connection:
        await connection.execute(text("UPDATE sentinel.agent_tokens SET revoked_at = now()"))
    async with as_console.connect() as connection:
        with pytest.raises(DBAPIError, match="remis en service"):
            await connection.execute(text("UPDATE sentinel.agent_tokens SET revoked_at = NULL"))


# --- Incidents et réponses ---


async def test_analyst_handles_an_incident_under_their_own_name(bench: Bench, app: FastAPI) -> None:
    await receive(bench, grave())
    browser = Browser(app)
    await browser.sign_in("lou", await account(bench, "lou", Role.ANALYST))
    (row,) = (await browser.get("/api/incidents")).json()["incidents"]
    path = f"/api/incidents/{row['number']}"
    assert (await browser.post(f"{path}/take")).status_code == 204
    note = await browser.post(f"{path}/notes", text="Clé vue : AKIAIOSFODNN7EXAMPLE")
    assert note.status_code == 204
    # Un auteur envoyé par le navigateur est refusé, pas ignoré.
    assert (await browser.post(f"{path}/notes", text="x", author="sam")).status_code == 422
    closing = {"verdict": "exercise", "summary": "Attaque rejouée"}
    assert (await browser.post(f"{path}/close", **closing)).status_code == 204
    again = await browser.post(f"{path}/close", **closing)
    assert again.status_code == 409
    assert "est clos" in again.json()["detail"]
    file = (await browser.get(path)).json()
    assert file["incident"]["status"] == "closed"
    assert file["incident"]["assignee"] == "lou"
    written = [
        entry for entry in file["entries"] if entry["action"] in {"taken", "noted", "closed"}
    ]
    assert {entry["author"] for entry in written} == {"lou"}
    assert "AKIAIOSFODNN7EXAMPLE" not in str(file)
    gestures = [e for e in await bench.journal() if e.get("incident", {}).get("author") == "lou"]
    assert {event["source_component"] for event in gestures} == {"console"}
    assert (await browser.get("/api/incidents")).json()["incidents"] == []
    for state in ("closed", "all"):
        assert (await browser.get("/api/incidents", state=state)).json()["total"] == 1
    assert (await browser.post(f"{path}/reopen", reason="Elle continue")).status_code == 204
    assert (await browser.get("/api/incidents/999")).status_code == 409


async def test_response_is_executed_only_when_an_analyst_agrees(
    bench: Bench, sign_in: SignIn
) -> None:
    token = await token_for(bench, "agent-rh")
    await receive(bench, grave("MCP-007"))
    workflows, _ = load_workflows()
    await Automation(bench.engine, "test", workflows, Catalogue.load()).play()
    viewer, analyst = await sign_in(Role.VIEWER), await sign_in(Role.ANALYST)
    (response,) = (await viewer.get("/api/responses")).json()["responses"]
    path = f"/api/responses/{response['number']}"
    assert (await viewer.post(f"{path}/approve", reason="Oui")).status_code == 403
    assert (await analyst.post(f"{path}/approve", reason=" ")).status_code == 422
    assert await is_valid(bench, token)
    approved = await analyst.post(f"{path}/approve", reason="Fuite confirmée")
    assert approved.json() == {"outcome": "1 jeton(s) révoqué(s)"}
    assert not await is_valid(bench, token)
    assert (await analyst.post(f"{path}/refuse", reason="Trop tard")).status_code == 409
    assert (await viewer.get("/api/responses")).json()["responses"] == []
    assert (await viewer.get("/api/responses", done=True)).json()["total"] == 1
    # Le message de l'automatisation est lu par un analyste, pas par un lecteur.
    (message,) = (await viewer.get("/api/notifications")).json()["messages"]
    reading = dict.fromkeys(("since", "up_to"), message["notification_id"])
    assert (await viewer.post("/api/notifications/read", **reading)).status_code == 403
    assert (await analyst.post("/api/notifications/read", **reading)).json() == {"read": 1}
    assert (await viewer.get("/api/notifications")).json()["total"] == 0


async def test_long_lists_say_how_much_they_hold(bench: Bench, sign_in: SignIn) -> None:
    await receive(bench, *[grave(agent=f"agent-{number}") for number in range(27)])
    analyst = await sign_in(Role.ANALYST)

    async def page(number: int, **wanted: str) -> tuple[int, int, int]:
        found = (await analyst.get("/api/incidents", page=number, **wanted)).json()
        return found["total"], found["page"], len(found["incidents"])

    assert [await page(number) for number in (1, 2)] == [(27, 1, 25), (27, 2, 2)]
    # La liste a raccourci pendant la lecture : la dernière page, pas une page vide.
    assert await page(9, state="all") == (27, 2, 2)
    assert await page(1, state="closed") == (0, 1, 0)
    assert (await analyst.get("/api/incidents", page=0)).status_code == 422
    assert (await analyst.get("/api/overview")).json()["first_incidents"][5:]
    assert "Page 2 sur 2, 27 en tout." in await desk(bench, "list", "--page", "2")
    assert "Page" not in await desk(bench, "list", "--closed")


async def test_only_displayed_messages_are_marked_as_read(bench: Bench, sign_in: SignIn) -> None:
    await receive(bench, grave())
    async with bench.owner.begin() as connection:
        await connection.execute(
            text(
                "INSERT INTO sentinel.notifications (incident_id, severity, message) "
                "SELECT incident_id, 'high', 'message ' || rank FROM sentinel.incidents, "
                "generate_series(1, 103) AS rank ORDER BY rank"
            )
        )
    analyst = await sign_in(Role.ANALYST)
    found = (await analyst.get("/api/notifications")).json()
    assert (found["total"], len(found["messages"])) == (103, 100)
    shown = [message["notification_id"] for message in found["messages"]]
    reading = {"since": min(shown), "up_to": max(shown)}
    assert (await analyst.post("/api/notifications/read", **reading)).json() == {"read": 100}
    left = (await analyst.get("/api/notifications")).json()["messages"]
    assert [message["message"] for message in left] == ["message 3", "message 2", "message 1"]


# --- Règles, approbations, quarantaines ---


async def test_new_rules_need_an_admin_their_password_and_the_exact_version(
    bench: Bench, app: FastAPI, sign_in: SignIn, rules: Rules
) -> None:
    browser, password = Browser(app), await account(bench, "lou", Role.ADMIN)
    await browser.sign_in("lou", password)
    before = (await browser.get("/api/policies")).json()
    assert (before["approved"], before["last_approval"]) == (False, None)
    assert before["fingerprint"] == rules.fingerprint
    assert "+  agent-rh" in before["changes"] or "agent-rh" in before["changes"]
    good = {"fingerprint": rules.fingerprint, "password": password, "reason": "Relu"}
    path = "/api/policies/approve"
    assert (await browser.post(path, **good | {"password": "mauvais"})).status_code == 403
    assert (await browser.post(path, **good | {"fingerprint": "0" * 64})).status_code == 409
    assert (await browser.post(path, **good | {"fingerprint": "0" * 12})).status_code == 422
    assert (await (await sign_in(Role.ANALYST)).post(path, **good)).status_code == 403
    assert await bench.rows("SELECT 1 FROM sentinel.policy_approvals") == []
    assert (await browser.post(path, **good)).status_code == 204
    after = (await browser.get("/api/policies")).json()
    assert (after["approved"], after["changes"]) == (True, "")
    assert after["last_approval"]["approved_by"] == "lou"
    approved = [e for e in await bench.journal() if e["event_type"] == "mcp_policy_approved"]
    assert [(e["operator"], e["source_component"]) for e in approved] == [("lou", "console")]


async def ask(bench: Bench, user: str = "sacha.montreuil") -> str:
    """Une action demandée par un agent, en attente d'un humain."""
    number = str(uuid4())
    details = (
        '{"arguments": "{\\"a\\": \\"\\u202etxt\\"}", "arguments_length": 9, "detections": []}'
    )
    async with bench.owner.begin() as connection:
        await connection.execute(
            text(
                "INSERT INTO sentinel.approvals (approval_id, correlation_id, agent_id, user_id,"
                " tool, args_hash, tool_definition_hash, policy_hash, reason, risk_score, details,"
                " expires_at) VALUES (:id, :id, 'agent-exploitation', :user, 'execute_mock_action',"
                " 'a', 'b', 'c', 'approval_required', 40, CAST(:details AS jsonb),"
                " now() + interval '10 minutes')"
            ),
            {"id": number, "user": user, "details": details},
        )
    return number


async def test_analyst_answers_an_agent_but_never_their_own(bench: Bench, app: FastAPI) -> None:
    first, second = await ask(bench), await ask(bench, user="lou")
    browser = Browser(app)
    await browser.sign_in("lou", await account(bench, "lou", Role.ANALYST))
    waiting = (await browser.get("/api/approvals")).json()
    assert {row["approval_id"] for row in waiting} == {first, second}
    # Un caractère qui renverse le sens de lecture est montré, pas appliqué.
    assert "\\u202e" in waiting[0]["details"]["arguments"]
    own = await browser.post(f"/api/approvals/{second}", answer="granted", reason="Pour moi")
    assert (own.status_code, "sa propre action" in own.json()["detail"]) == (409, True)
    granted = await browser.post(f"/api/approvals/{first}", answer="granted", reason="Prévu")
    assert granted.status_code == 204
    twice = await browser.post(f"/api/approvals/{first}", answer="refused", reason="Non")
    assert twice.status_code == 409
    rows = await bench.rows(
        "SELECT decision, decided_by FROM sentinel.approvals WHERE decision IS NOT NULL"
    )
    assert rows == [("granted", "lou")]


async def test_only_an_admin_releases_a_tool(bench: Bench, sign_in: SignIn) -> None:
    async with bench.owner.begin() as connection:
        await connection.execute(
            text(
                "INSERT INTO sentinel.tool_quarantines (quarantine_id, server, tool, approved_hash,"
                " observed_hash) VALUES (gen_random_uuid(), 'laboratoire-documents',"
                " 'search_documents', 'a', 'b')"
            )
        )
    admin = await sign_in(Role.ADMIN)
    monitoring = (await admin.get("/api/monitoring")).json()
    blocked = [tool["name"] for tool in monitoring["tools"] if tool["quarantined_at"]]
    assert blocked == ["search_documents"]
    path = "/api/quarantines/search_documents/release"
    assert (await admin.post(path, reason="Vérifié")).status_code == 204
    assert (await admin.post(path, reason="Vérifié")).status_code == 409


# --- Consultation ---


async def test_alerts_are_filtered_and_show_their_incident(bench: Bench, sign_in: SignIn) -> None:
    await receive(
        bench, grave(tools="read_sensitive_file"), grave("MCP-008", agent="agent-accueil")
    )
    browser = await sign_in(Role.VIEWER)

    async def rules(**query: Any) -> list[str]:
        answer = await browser.get("/api/alerts", period="all", **query)
        assert answer.status_code == 200, answer.text
        return [alert["rule_id"] for alert in answer.json()["alerts"]]

    assert sorted(await rules()) == ["MCP-002", "MCP-008"]
    assert await rules(status="new") == ["MCP-002"]
    assert await rules(status="none") == await rules(severity="medium") == ["MCP-008"]
    assert await rules(agent="agent-rh") == await rules(rule="MCP-002") == ["MCP-002"]
    # Au-delà de la dernière page : celle-ci, plutôt qu'une liste vide trompeuse.
    assert await rules(page=2) == await rules()
    listed = (await browser.get("/api/alerts", period="all")).json()
    assert listed["total"] == 2
    assert "splunk_sid" not in listed["alerts"][0]
    for wrong in ({"rule": "x"}, {"agent": '"'}, {"inconnu": "1"}, {"page": 0}):
        assert (await browser.get("/api/alerts", **wrong)).status_code == 422


async def test_decisions_behind_an_alert_come_from_splunk(
    bench: Bench, sign_in: SignIn, neighbours: Neighbours
) -> None:
    events = [str(uuid4()) for _ in range(3)]
    await receive(bench, grave(event_ids=events))
    decided = zip(events, ("deny", "deny", "allow"), strict=True)
    neighbours.answers["event_id IN"] = [
        {"event_id": event, "decision": decision} for event, decision in decided
    ]
    browser = await sign_in(Role.VIEWER)
    (alert,) = (await browser.get("/api/alerts", period="all")).json()["alerts"]
    answer = await browser.get("/api/alerts/decisions", alert=alert["alert_id"])
    assert answer.json() == {alert["alert_id"]: {"deny": 2, "allow": 1}}


async def test_events_come_from_splunk_page_by_page(
    sign_in: SignIn, neighbours: Neighbours
) -> None:
    neighbours.answers["dedup event_id"] = [splunk_event(120, event_type="mcp_tool_decision")]
    browser = await sign_in(Role.VIEWER)
    answer = (await browser.get("/api/events", agent="agent-rh", page=2, period="7d")).json()
    assert (answer["total"], answer["last_page"]) == (120, 3)
    assert answer["events"] == [{"index": "mcp_gateway", "event_type": "mcp_tool_decision"}]
    (search,) = neighbours.searches
    assert 'agent_id="agent-rh"' in search["search"]
    assert "rank>50 AND rank<=100" in search["search"]
    assert search["earliest_time"] == "-7d"
    assert answer["spl"] in search["search"]


async def test_console_works_and_says_so_when_splunk_is_off(
    bench: Bench, sign_in: SignIn, neighbours: Neighbours
) -> None:
    await receive(bench, grave())
    neighbours.splunk_is_up, neighbours.gateway = False, None
    browser = await sign_in(Role.VIEWER)
    overview = (await browser.get("/api/overview")).json()
    assert overview["waiting"]["incidents"] == 1
    assert overview["gateway"] == {"reachable": False, "checks": {}}
    for path in ("/api/overview/activity", "/api/events", "/api/splunk/statistics"):
        answer = await browser.get(path)
        assert answer.status_code == 503
        assert "Splunk ne répond pas" in answer.json()["detail"]
    state = (await browser.get("/api/splunk")).json()
    assert state["search"]["available"] is state["hec"]["healthy"] is False
    # Les événements attendent dans le journal : rien n'est perdu.
    assert state["journal"]["pending"] > 0


async def test_splunk_page_counts_every_index(sign_in: SignIn, neighbours: Neighbours) -> None:
    neighbours.answers["by index"] = [
        {"index": "mcp_gateway", "count": "12", "first": "1798000000", "last": "1798068689"}
    ]
    neighbours.answers["_time span=1d"] = [{"_time": "2026-12-25T00:00:00Z", "events": "12"}]
    browser = await sign_in(Role.VIEWER)
    assert (await browser.get("/api/splunk")).json()["search"]["version"] == "10.6.2"
    shown = (await browser.get("/api/splunk/statistics")).json()
    assert {row["index"]: row["events"] for row in shown["indexes"]} == {
        "mcp_gateway": 12,
        **dict.fromkeys(
            ("mcp_security", "mcp_detection", "mcp_audit", "mcp_incidents", "mcp_threat_intel"), 0
        ),
    }
    # Seules les règles de détection, avec leurs alertes.
    assert [(rule["rule_id"], rule["alerts"]) for rule in shown["rules"]] == [("MCP-002", 0)]


async def test_threats_are_explained_not_proven(bench: Bench, sign_in: SignIn) -> None:
    await receive(bench, grave(atlas_techniques=["AML.T0053", "AML.T9999"]))
    browser = await sign_in(Role.VIEWER)
    answer = (await browser.get("/api/threats", period="all")).json()
    known, unknown = answer["techniques"]
    assert (known["technique_id"], known["alerts"], known["rules"]) == ("AML.T0053", 1, ["MCP-002"])
    assert known["context"]["mitigations"]
    assert unknown["context"]["status"] == "unknown"
    assert answer["catalogue"]["source"] == "MITRE ATLAS"


async def test_reports_count_what_happened(bench: Bench, app: FastAPI) -> None:
    now = int(time.time()) - 120
    await receive(bench, grave(at=now), grave("MCP-007", agent="agent-accueil", at=now))
    browser = Browser(app)
    await browser.sign_in("lou", await account(bench, "lou", Role.ANALYST))
    first = (await browser.get("/api/incidents")).json()["incidents"][0]["number"]
    closing = {"verdict": "false_positive", "summary": "=HYPERLINK(1)"}
    await browser.post(f"/api/incidents/{first}/close", **closing)
    report = (await browser.get("/api/reports", period="24h")).json()
    assert report["alerts"] == {"high": 1, "critical": 1}
    handling = report["handling"]
    assert (handling["opened"], handling["closed"]) == (2, 1)
    assert handling["verdicts"] == {"false_positive": 1}
    assert handling["seconds_to_close"] >= 0
    assert handling["seconds_to_alert"] >= 60
    assert sum(rule["false_positives"] for rule in report["rules"]) == 1
    sheet = await browser.get("/api/reports/incidents.csv", period="24h")
    assert sheet.headers["content-type"] == "text/csv; charset=utf-8"
    assert "attachment" in sheet.headers["content-disposition"]
    # Un tableur ne doit pas exécuter ce qu'un texte contient.
    assert "'=HYPERLINK(1)" in sheet.text
    alerts = (await browser.get("/api/reports/alerts.csv", period="24h")).text
    assert "MCP-007;Data Exfiltration;critique" in alerts
