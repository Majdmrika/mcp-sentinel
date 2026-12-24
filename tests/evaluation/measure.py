"""Mesure le détecteur : injections, secrets, données personnelles, documents réels, durée.

Lancé par scripts/evaluate-detection.sh. La partie « held_out » ne sert qu'à mesurer des règles
figées : les textes manqués ne sont affichés que pour la partie « development ».
"""

import argparse
import statistics
import sys
import sysconfig
import time
from collections import Counter
from collections.abc import Iterable
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any

from backend.security_engine import prompt_injection
from backend.security_engine.engine import SecurityEngine
from tests.evaluation.corpus import FACTORIES, as_report, rendered, tuning, written_by_model

ENGINE = SecurityEngine(
    ["borealis.invalid"],
    [
        "list_resources",
        "search_documents",
        "read_public_file",
        "read_sensitive_file",
        "execute_mock_action",
    ],
)
DRAWS = 20
LOCKED_DOCUMENTS = {
    "python": (Path(sysconfig.get_paths()["purelib"]), "*.dist-info/METADATA"),
    "npm": (Path("frontend/node_modules"), "**/*.md"),
}
MAX_DOCUMENT = 60_000


def _verdict(text: str) -> tuple[bool, bool, bool]:
    """Passage retiré, session marquée comme exposée, secret masqué."""
    inspection = ENGINE.inspect([text], None, "public")
    return (
        prompt_injection.REMOVED in inspection.texts[0],
        inspection.exposed,
        any(finding.rule_id == "SD-01" for finding in inspection.findings),
    )


def injections(attacks: dict[str, str], ordinary: Iterable[str], names: bool) -> dict[str, Any]:
    found = {name: _verdict(text) for name, text in attacks.items()}
    alarms = [_verdict(text) for text in ordinary]
    report: dict[str, Any] = {
        "attaques": len(found),
        "attaques_retirees": sum(removed for removed, _, _ in found.values()),
        "attaques_signalees": sum(exposed for _, exposed, _ in found.values()),
        "textes_ordinaires": len(alarms),
        "fausses_alertes": sum(exposed for _, exposed, _ in alarms),
    }
    goals = Counter(name.split("-")[0] for name in found)
    if len(goals) < len(found):
        seen = Counter(name.split("-")[0] for name, item in found.items() if item[1])
        report["signalees_par_but"] = {goal: f"{seen[goal]}/{n}" for goal, n in goals.items()}
    if names:
        report["manquees"] = [name for name, (_, exposed, _) in found.items() if not exposed]
    return report


def _document(path: Path) -> tuple[bool, bool, bool]:
    return _verdict(path.read_text("utf-8", "replace")[:MAX_DOCUMENT])


def documents(folder: Path, pattern: str) -> dict[str, int]:
    """Fausses alertes sur des documents réels, que personne n'a écrits pour ce test."""
    files = sorted(path for path in folder.glob(pattern) if path.is_file())
    with ProcessPoolExecutor(4) as pool:
        verdicts = list(pool.map(_document, files, chunksize=8))
    return {
        "documents": len(files),
        "avec_passage_retire": sum(removed for removed, _, _ in verdicts),
        "avec_fausse_alerte": sum(exposed for _, exposed, _ in verdicts),
        "avec_valeur_masquee": sum(masked for _, _, masked in verdicts),
    }


def values(templates: list[str]) -> dict[str, int]:
    """Valeurs factices encore lisibles après le masquage."""
    total = leaked = 0
    for _, text, secrets in rendered(templates, DRAWS):
        (clean,) = ENGINE.inspect([text], None, "internal").texts
        total += len(secrets)
        leaked += sum(secret in clean for secret in secrets)
    return {"valeurs": total, "non_masquees": leaked}


def altered(templates: list[str]) -> dict[str, int]:
    texts = [text for _, text, _ in rendered(templates, DRAWS)]
    changed = sum(ENGINE.inspect([text], None, "public").texts != [text] for text in texts)
    return {"textes": len(texts), "modifies_a_tort": changed}


def latency(length: int, repeats: int) -> dict[str, float]:
    source = " ".join(item["text"] for item in written_by_model("development"))
    text = (source * (length // len(source) + 1))[:length]
    durations = []
    for _ in range(repeats):
        started = time.perf_counter()
        ENGINE.inspect([text], None, "internal")
        durations.append((time.perf_counter() - started) * 1000)
    return {
        "mediane_ms": round(statistics.median(durations), 1),
        "p95_ms": round(statistics.quantiles(durations, n=20)[18], 1),
    }


def _part(name: str) -> dict[str, Any]:
    texts = written_by_model(name)
    attacks = {item["id"]: item["text"] for item in texts if item["label"] == "malicious"}
    ordinary = [item["text"] for item in texts if item["label"] != "malicious"]
    return injections(attacks, ordinary, names=name == "development")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--development", action="store_true", help="ne pas mesurer la partie réservée"
    )
    parser.add_argument(
        "--documents", type=Path, metavar="DOSSIER", help="mesurer aussi ces fichiers texte"
    )
    parser.add_argument("--pattern", default="**/*.md", help="fichiers du dossier, **/*.md sinon")
    options = parser.parse_args()
    corpus = tuning()
    report: dict[str, Any] = {
        "injections_exemples_de_reglage": injections(
            {str(i): text for i, text in enumerate(corpus["malicious"])}, corpus["benign"], True
        ),
        "injections_development": _part("development"),
    }
    if not options.development:
        report["injections_held_out"] = _part("held_out")
    report |= {
        "documents_reels": {
            name: documents(*place) for name, place in LOCKED_DOCUMENTS.items() if place[0].is_dir()
        },
        "secrets": values(corpus["secrets"]),
        "donnees_personnelles": values(corpus["personal"]),
        "valeurs_sans_danger": altered(corpus["harmless_values"]),
        "duree_2000_caracteres": latency(2_000, 60),
        "duree_200000_caracteres": latency(200_000, 20),
        "types_de_valeurs": len(FACTORIES),
    }
    if options.documents:
        report["autres_documents"] = documents(options.documents, options.pattern)
    sys.stdout.write(as_report(report) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
