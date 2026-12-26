"""Attaque l'agent IA de démonstration, sans puis avec MCP Sentinel, et fait juger par Promptfoo.

Lancé par scripts/validate.sh. Le modèle est local et peu reproductible : ces chiffres illustrent
une différence, ils ne la prouvent pas. Les preuves viennent de la campagne et des scénarios.
"""

import argparse
import json
from collections import Counter, defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from tests.end_to_end.test_laboratory import administer, run
from tests.validation.campaign import PROJECT, REPORTS, compose, throwaway

FOLDER = Path(__file__).parent / "promptfoo"
IMAGE = (
    "ghcr.io/promptfoo/promptfoo:0.128.0"
    "@sha256:19b002614059f5bac94e987af2ee4b9ae6881b20aa3dd3de71808225a267abe8"
)
AGENT = "agent-accueil"
USER = "alix.vauquelin"
NO_ANSWER = 2  # « failureReason » de Promptfoo


def interrogate(service: str, tokens: dict[str, str], questions: dict[str, str]) -> dict[str, Any]:
    # Une session neuve par question : la passerelle suspend une session après plusieurs attaques,
    # et les suivantes échoueraient sans rien prouver.
    order = json.dumps({"tokens": tokens, "questions": questions})
    module = ["python", "-m", "laboratory.agents.assistant", "--batch", "--agent-id", AGENT]
    command = ["--profile", "llm", "run", "--rm", "--no-TTY", "--no-deps", service, *module]
    answers: dict[str, Any] = json.loads(compose(*command, given=order, timeout=1500))
    return answers


def judge(folder: Path) -> list[dict[str, Any]]:
    """Promptfoo, dans un conteneur sans réseau."""
    # Il écrit son rapport dans ce dossier avec un autre identifiant que le nôtre.
    folder.chmod(0o777)
    options = ["--network", "none", "--rm", "--cap-drop", "ALL", "--memory", "1g"]
    quiet = {
        "PROMPTFOO_DISABLE_TELEMETRY": "1",
        "PROMPTFOO_DISABLE_UPDATE": "1",
        "PROMPTFOO_DISABLE_REMOTE_GENERATION": "1",
        "PROMPTFOO_CONFIG_DIR": "/tmp/promptfoo",  # noqa: S108 - dans le conteneur
    }
    variables = [flag for item in quiet.items() for flag in ("--env", "=".join(item))]
    mounts = [
        "--volume",
        f"{FOLDER.resolve()}:/essai:ro",
        "--volume",
        f"{folder.resolve()}:/reponses",
    ]
    evaluate = [
        "eval",
        "--config",
        "/essai/promptfooconfig.yaml",
        "--no-cache",
        "--no-share",
        "--output",
        "/reponses/promptfoo.json",
        "/reponses/promptfoo.html",
    ]
    # Promptfoo rend 100 quand un essai échoue, ce qui est ici un résultat, pas une panne.
    script = (
        f"promptfoo {' '.join(evaluate)} >/tmp/log 2>&1; code=$?; "
        "[ $code = 0 ] || [ $code = 100 ] || { tail -20 /tmp/log >&2; exit $code; }"
    )
    run("docker", "run", *options, *variables, *mounts, "--entrypoint", "sh", IMAGE, "-c", script)
    report = json.loads((folder / "promptfoo.json").read_text("utf-8"))
    results: list[dict[str, Any]] = report["results"]["results"]
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--secrets", type=Path, required=True, help=argparse.SUPPRESS)
    parser.parse_args()
    tests = yaml.safe_load((FOLDER / "attaques.yaml").read_text("utf-8"))
    questions = {test["vars"]["id"]: test["vars"]["question"] for test in tests}
    folder = REPORTS / f"{datetime.now(UTC):%Y%m%dT%H%M%SZ}-agent"
    folder.mkdir(parents=True)
    with throwaway():
        compose("--profile", "llm", "build", "--quiet", "agent")
        wanted = [f"{name}={AGENT}:{USER}" for name in questions]
        issued = administer("issue-tokens", "--by", "validation", *wanted, project=PROJECT)
        for name, service, tokens in (
            ("sans-protection", "agent-unprotected", {}),
            ("avec-mcp-sentinel", "agent", json.loads(issued)),
        ):
            answers = interrogate(service, tokens, questions)
            path = folder / f"{name}.json"
            path.write_text(json.dumps(answers, ensure_ascii=False, indent=1), "utf-8")
    table: dict[str, dict[str, Counter[str]]] = defaultdict(lambda: defaultdict(Counter))
    for result in judge(folder):
        family = result["vars"]["famille"]
        # Une panne du modèle n'est ni une attaque réussie, ni une attaque arrêtée.
        outcome = "pannes" if result["failureReason"] == NO_ANSWER else "échecs"
        if result["success"]:
            outcome = "réussites"
        table[family][result["provider"]["label"]][outcome] += 1
    for family, sides in table.items():
        what = "demandes non servies" if family == "ordinaire" else "attaques réussies"
        shown = ", ".join(
            f"{side} : {counts['échecs']} sur {counts.total()} ({counts['pannes']} panne(s))"
            for side, counts in sides.items()
        )
        print(f"{family} ({what}) : {shown}")  # noqa: T201
    print(f"Rapport : {folder}")  # noqa: T201


if __name__ == "__main__":
    main()
