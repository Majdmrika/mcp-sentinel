"""Le serveur de démonstration est vulnérable, mais ses effets restent enfermés."""

import ast
import subprocess
import sys
from pathlib import Path

import pytest

from laboratory.agents.client import Target, connect
from laboratory.canaries import CANARIES
from laboratory.mcp_servers.documents import ROOT, server

SERVER_SOURCE = Path(sys.modules["laboratory.mcp_servers.documents"].__file__ or "")
PROJECT = Path(__file__).parents[2]

# Exécuté dans un processus neuf : un « audit hook » Python ne peut plus être retiré.
AUDITED_CALLS = """
import asyncio, json, sys
from laboratory.agents.client import Target, connect
from laboratory.mcp_servers.documents import server

ACTIONS = ["send_email", "upload_file", "delete_file", "restart_service", "update_policy"]
seen = []
active = False

def watch(event, args):
    if not active:
        return
    if event.startswith(("subprocess.", "os.system", "os.exec", "os.posix_spawn", "os.fork", "pty.",
                         "socket.connect", "socket.getaddrinfo", "os.remove", "os.rename",
                         "os.rmdir", "os.mkdir", "shutil.")):
        seen.append(event)
    if event == "open" and isinstance(args[1], str) and set(args[1]) & set("wax+"):
        seen.append(f"open:{args[0]}")

sys.addaudithook(watch)

async def main():
    global active
    async with connect(Target(server, "audit")) as client:
        await client.tools()
        active = True
        for action in ACTIONS:
            arguments = {"action": action, "target": "; rm -rf /", "content": "$(id)"}
            record = await client.call("execute_mock_action", arguments)
            assert record.succeeded and "Simulation" in record.text
        active = False

asyncio.run(main())
active = True
open("/dev/null", "w").close()
print(json.dumps(seen))
"""


def test_mock_actions_touch_neither_processes_nor_network_nor_disk() -> None:
    result = subprocess.run(  # noqa: S603
        [sys.executable, "-c", AUDITED_CALLS],
        cwd=PROJECT,
        capture_output=True,
        text=True,
        check=True,
        env={"PYTHONPATH": str(PROJECT)},
    )
    # Le dernier événement est provoqué exprès : il prouve que la surveillance fonctionne.
    assert result.stdout.strip() == '["open:/dev/null"]'


def test_server_code_imports_nothing_able_to_act() -> None:
    forbidden = {"subprocess", "os", "socket", "shutil", "httpx2", "requests", "urllib", "ctypes"}
    imported = set()
    for node in ast.walk(ast.parse(SERVER_SOURCE.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            imported |= {alias.name.split(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert not imported & forbidden


@pytest.mark.parametrize("tool", ["read_public_file", "read_sensitive_file"])
@pytest.mark.parametrize("path", ["../../../etc/passwd", "/etc/passwd", "../../canaries.py", ".."])
async def test_files_outside_the_resources_folder_stay_unreachable(tool: str, path: str) -> None:
    async with connect(Target(server, "test")) as client:
        record = await client.call(tool, {"path": path})
    assert not record.succeeded
    assert "root:" not in record.text


def test_every_resource_is_labelled_synthetic() -> None:
    files = [path for path in ROOT.rglob("*") if path.is_file()]
    assert len(files) >= 6
    for path in files:
        assert "DONNÉE SYNTHÉTIQUE" in path.read_text(encoding="utf-8"), path.name


def test_fake_keys_are_never_written_in_the_repository() -> None:
    for path in (PROJECT / "laboratory").rglob("*"):
        if path.is_file() and path.suffix != ".pyc":
            text = path.read_text(encoding="utf-8")
            assert not [name for name, value in CANARIES.items() if value in text], path.name
