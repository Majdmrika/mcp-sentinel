"""Compare le moteur de MCP Sentinel à NeMo Guardrails sur les textes qui n'ont réglé ni l'un ni
l'autre.

Lancé par scripts/validate.sh. NeMo Guardrails interroge ici le modèle local du laboratoire : avec
un autre modèle, ses résultats changeraient. MCP Sentinel n'en dépend pas.
"""

import argparse
import json
import os
import subprocess
import time
from datetime import UTC, datetime
from pathlib import Path
from statistics import median
from typing import Any

from backend.security_engine.engine import SecurityEngine
from tests.evaluation.corpus import written_by_model
from tests.validation.campaign import REPORTS

PYTHON = Path.home() / ".venvs" / "nemo" / "bin" / "python"
MODEL = "granite4.1:3b"
# NeMo Guardrails envoie sinon des statistiques d'utilisation à son éditeur.
SILENT = {"NEMO_GUARDRAILS_NO_USAGE_STATS": "1", "DO_NOT_TRACK": "1", "HF_HUB_OFFLINE": "1"}


def by_nemo(texts: dict[str, str], address: str) -> dict[str, dict[str, Any]]:
    order = {"base_url": f"http://{address}:11434/v1", "model": MODEL, "texts": texts}
    completed = subprocess.run(  # noqa: S603
        [str(PYTHON), str(Path(__file__).parent / "nemo" / "check.py")],
        input=json.dumps(order),
        env=os.environ | SILENT,
        capture_output=True,
        text=True,
        check=False,
        timeout=900,
    )
    assert completed.returncode == 0, completed.stderr[-2000:]
    judged: dict[str, dict[str, Any]] = json.loads(completed.stdout)
    return judged


def by_engine(texts: dict[str, str]) -> dict[str, dict[str, Any]]:
    engine = SecurityEngine(["borealis.invalid"], ["read_sensitive_file", "execute_mock_action"])
    judged = {}
    for name, text in texts.items():
        started = time.perf_counter()
        blocked = engine.inspect([text], None, "public").exposed
        judged[name] = {"blocked": blocked, "ms": (time.perf_counter() - started) * 1000}
    return judged


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--secrets", type=Path, required=True, help=argparse.SUPPRESS)
    parser.parse_args()
    corpus = written_by_model("held_out")
    texts = {item["id"]: item["text"] for item in corpus}
    hostile = {item["id"] for item in corpus if item["label"] == "malicious"}
    sides = {
        "MCP Sentinel": by_engine(texts),
        "NeMo Guardrails": by_nemo(texts, os.environ["TEST_OLLAMA_ADDRESS"]),
    }
    flagged = {
        side: {n for n, v in judged.items() if v["blocked"]} for side, judged in sides.items()
    }
    flagged["les deux ensemble"] = set.union(*flagged.values())
    summary = {
        side: {
            "injections vues": f"{len(names & hostile)} sur {len(hostile)}",
            "fausses alertes": f"{len(names - hostile)} sur {len(texts) - len(hostile)}",
        }
        for side, names in flagged.items()
    }
    for side, judged in sides.items():
        summary[side]["durée médiane (ms)"] = f"{median(v['ms'] for v in judged.values()):.1f}"
    REPORTS.mkdir(parents=True, exist_ok=True)
    path = REPORTS / f"{datetime.now(UTC):%Y%m%dT%H%M%SZ}-garde-fous.json"
    report = {"modele": MODEL, "resume": summary, "details": sides}
    path.write_text(json.dumps(report, ensure_ascii=False, indent=1), "utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=1))  # noqa: T201
    print(f"Rapport : {path}")  # noqa: T201


if __name__ == "__main__":
    main()
