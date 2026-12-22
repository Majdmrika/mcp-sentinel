"""Gitleaks doit réellement bloquer un secret. Les valeurs sont fabriquées pendant le test."""

import secrets
import shutil
import subprocess
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[2]
GIT = shutil.which("git") or "git"


@pytest.fixture
def repository(tmp_path: Path) -> Path:
    """Dépôt jetable avec le même crochet et les mêmes règles que le projet."""
    for relative in (".githooks/pre-commit", ".gitleaks.toml", ".tools/gitleaks"):
        target = tmp_path / relative
        target.parent.mkdir(exist_ok=True)
        shutil.copy(ROOT / relative, target)
        target.chmod(0o755)
    (tmp_path / ".gitignore").write_text(".tools/\n", encoding="utf-8")
    for arguments in (
        ["init", "--quiet"],
        ["config", "user.name", "test"],
        ["config", "user.email", "test@example.invalid"],
        ["config", "core.hooksPath", ".githooks"],
    ):
        subprocess.run([GIT, *arguments], cwd=tmp_path, check=True)  # noqa: S603
    return tmp_path


def commit(repository: Path, content: str) -> subprocess.CompletedProcess[str]:
    (repository / "exemple.txt").write_text(content, encoding="utf-8")
    subprocess.run([GIT, "add", "--all"], cwd=repository, check=True)  # noqa: S603
    return subprocess.run(  # noqa: S603
        [GIT, "commit", "--quiet", "-m", "essai"],
        cwd=repository,
        capture_output=True,
        text=True,
        check=False,
    )


def test_ordinary_file_can_be_committed(repository: Path) -> None:
    result = commit(repository, f"identifiant de corrélation : {uuid.uuid4()}\n")
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize(
    ("rule", "template"),
    [
        ("splunk-hec-token", "SPLUNK_HEC_TOKEN={uuid}\n"),
        ("splunk-hec-token", 'headers = {{"Authorization": "Splunk {uuid}"}}\n'),
        ("github-pat", "jeton = ghp_{alnum}\n"),
    ],
)
def test_secret_blocks_the_commit(repository: Path, rule: str, template: str) -> None:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
    alnum = "".join(secrets.choice(alphabet) for _ in range(36))
    token = str(uuid.uuid4())
    result = commit(repository, template.format(uuid=token, alnum=alnum))
    output = result.stdout + result.stderr
    assert result.returncode != 0
    assert rule in output
    assert token not in output
    assert alnum not in output


def test_missing_gitleaks_blocks_the_commit(repository: Path) -> None:
    (repository / ".tools" / "gitleaks").unlink()
    result = commit(repository, "texte ordinaire\n")
    assert result.returncode != 0
    assert "Gitleaks est absent" in result.stderr
