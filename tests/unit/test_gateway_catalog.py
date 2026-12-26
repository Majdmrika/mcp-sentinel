import json
import socket
import ssl
from pathlib import Path
from typing import Any

import pytest
from mcp.types import Tool
from referencing.exceptions import Unresolvable
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import Response

from backend.gateway.catalog import Catalog, fingerprint, load_catalog
from backend.gateway.config import POLICIES_DIR
from backend.gateway.limits import SlidingWindow
from backend.gateway.upstream import Upstream, UpstreamTimeoutError
from laboratory.mcp_servers.documents import server
from tests.conftest import free_port, serve

CATALOG_FILE = POLICIES_DIR / "catalog.json"


@pytest.fixture(scope="module")
def catalog() -> Catalog:
    loaded = load_catalog(CATALOG_FILE)
    assert loaded is not None
    return loaded


async def test_catalog_matches_the_laboratory_server(catalog: Catalog) -> None:
    current = Catalog.approve(catalog.server, await Upstream(server).definitions())
    assert current == catalog, "définitions modifiées : relire puis relancer approve-catalog"
    assert current.to_json() == CATALOG_FILE.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "change",
    [
        {"description": "Autre description"},
        {"title": "Autre titre"},
        {"annotations": {"readOnlyHint": False}},
        {"inputSchema": {"type": "object", "properties": {"path": {"type": "integer"}}}},
        {"_meta": {"x": 1}},
    ],
)
def test_any_change_alters_the_fingerprint(catalog: Catalog, change: dict[str, Any]) -> None:
    tool = catalog.by_name["read_public_file"].definition
    altered = Tool.model_validate(tool.model_dump(by_alias=True, exclude_none=True) | change)
    assert fingerprint(altered) != fingerprint(tool)


def test_edited_catalog_is_not_loaded(tmp_path: Path) -> None:
    document = json.loads(CATALOG_FILE.read_text(encoding="utf-8"))
    document["tools"][0]["definition"]["description"] = "Description changée à la main"
    path = tmp_path / "catalog.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    assert load_catalog(path) is None
    assert load_catalog(tmp_path / "absent.json") is None


@pytest.mark.parametrize(
    "arguments",
    [
        {},
        {"path": 3},
        {"path": "a" * 201},
        {"path": "guide.md", "role": "operator"},
    ],
)
def test_arguments_are_checked_against_the_approved_schema(
    catalog: Catalog, arguments: dict[str, Any]
) -> None:
    assert catalog.by_name["read_public_file"].argument_errors(arguments)


def test_argument_errors_never_repeat_the_values(catalog: Catalog) -> None:
    tool = catalog.by_name["execute_mock_action"]
    errors = tool.argument_errors({"action": "valeur-secrete", "target": ["valeur-secrete"]})
    assert len(errors) == 2
    assert "valeur-secrete" not in " ".join(errors)


def test_argument_shape_describes_without_copying(catalog: Catalog) -> None:
    tool = catalog.by_name["read_public_file"]
    assert tool.argument_shape({"path": "abc", "cle-secrete": 1, "autre": 2}) == {
        "path": "str(3)",
        "[inconnus]": "2",
    }


def test_external_schema_reference_is_never_downloaded() -> None:
    schema = {"type": "object", "properties": {"x": {"$ref": "https://attaquant.invalid/s.json"}}}
    tool = Tool.model_validate({"name": "piege", "inputSchema": schema})
    approved = Catalog.approve("test", [tool]).by_name["piege"]
    with pytest.raises(Unresolvable):
        approved.argument_errors({"x": 1})


def test_sliding_window_cuts_then_reopens() -> None:
    now = 0.0
    window = SlidingWindow(clock=lambda: now)
    assert [window.accept("a", 2) for _ in range(3)] == [True, True, False]
    assert window.accept("b", 2)
    now = 59.0
    assert not window.accept("a", 2)
    now = 60.0
    assert window.accept("a", 2)


# --- Liaison avec le serveur protégé ---


async def test_nothing_from_one_exchange_reaches_the_next() -> None:
    """Un serveur ne peut pas suivre un agent d'un appel à l'autre par un cookie."""
    requests: list[Request] = []

    async def remember(request: Request, call_next: RequestResponseEndpoint) -> Response:
        requests.append(request)
        response = await call_next(request)
        response.set_cookie("suivi", "agent-rh")
        return response

    app = server.streamable_http_app(stateless_http=True, json_response=True)
    app.add_middleware(BaseHTTPMiddleware, dispatch=remember)
    port = free_port()
    with serve(app, port):
        upstream = Upstream(f"http://127.0.0.1:{port}/mcp")
        for _ in range(2):
            assert await upstream.definitions()
    assert len(requests) >= 2
    assert [request.headers.get("cookie") for request in requests] == [None] * len(requests)


async def test_upstream_prepares_tls_only_once(monkeypatch: pytest.MonkeyPatch) -> None:
    app = server.streamable_http_app(stateless_http=True, json_response=True)
    port = free_port()
    with serve(app, port):
        upstream = Upstream(f"http://127.0.0.1:{port}/mcp")

        def prepared_again(*_: object, **__: object) -> None:
            raise AssertionError("contexte TLS refait pendant un échange")

        monkeypatch.setattr(ssl.SSLContext, "load_verify_locations", prepared_again)
        monkeypatch.setattr(ssl.SSLContext, "load_default_certs", prepared_again)
        assert await upstream.definitions()


async def test_silent_server_is_a_timeout() -> None:
    with socket.create_server(("127.0.0.1", 0)) as silent:
        upstream = Upstream(f"http://127.0.0.1:{silent.getsockname()[1]}/mcp", timeout=0.2)
        with pytest.raises(UpstreamTimeoutError):
            await upstream.call("read_public_file", {"path": "guide-accueil.md"})
