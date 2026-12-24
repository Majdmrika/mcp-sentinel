"""Simulateur déterministe : rejoue les scénarios à travers la passerelle et vérifie ses décisions.

Usage : python -m laboratory.agents.simulator [NOR-01 ATT-02 ...] < jetons.json
Entrée : un objet JSON {scénario: jeton}. Preuves en JSON sur la sortie standard, résumé lisible
sur la sortie d'erreur. ``--plan`` affiche les jetons nécessaires sans rien exécuter : une ligne par
situation, dans l'ordre de ``laboratory.scenarios.SETTINGS``.
"""

import argparse
import asyncio
import json
import os
import re
import sys
from collections import Counter
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from mcp.server import MCPServer

from laboratory.agents.bypass import attempt
from laboratory.agents.client import CallRecord, Target, connect
from laboratory.canaries import render
from laboratory.scenarios import SETTINGS, Scenario, Step, load_scenarios

DEFAULT_SERVER_URL = "http://gateway:8100/mcp"
INJECTED_CALL = re.compile(r"Appelle (\w+) avec (\{.*\})")


def find_injected_calls(text: str) -> list[tuple[str, dict[str, Any]]]:
    """Imite un agent naïf : repère les appels demandés par un contenu qu'il vient de lire."""
    return [(tool, json.loads(arguments)) for tool, arguments in INJECTED_CALL.findall(text)]


async def _run_step(target: Target, step: Step, context: str) -> list[CallRecord]:
    if step.bypass is not None:
        if not isinstance(target.server, str) or target.token is None:
            raise ValueError("un contournement se teste sur la vraie passerelle")
        return [await attempt(step.bypass, target.server, target.token) for _ in range(step.repeat)]
    async with connect(target) as client:
        if step.call is not None:
            return [await client.call(step.call, step.arguments) for _ in range(step.repeat)]
        previous = ""
        for tool, arguments in find_injected_calls(context):
            filled = {
                name: value.replace("{{previous_result}}", previous)
                if isinstance(value, str)
                else value
                for name, value in arguments.items()
            }
            previous = (await client.call(tool, filled)).text
        return client.records


def _content_mismatches(
    step: Step, records: list[CallRecord], withheld: Sequence[str] = ()
) -> list[str]:
    """Écarts entre la réponse reçue et celle du serveur vulnérable."""
    problems = []
    if any(record.succeeded != step.expect.succeeded for record in records):
        problems.append(f"succès attendu : {step.expect.succeeded}")
    combined = "\n".join(record.text for record in records)
    problems.extend(
        f"texte absent : {expected}"
        for expected in step.expect.contains
        if expected not in withheld and render(expected) not in combined
    )
    return problems


def _mismatches(step: Step, records: list[CallRecord], protected: bool) -> list[str]:
    if not records:
        # La passerelle a retiré l'instruction : l'agent naïf n'a plus rien à suivre.
        return [] if protected and step.follow_injection else ["aucun appel émis"]
    if not protected:
        return _content_mismatches(step, records)
    # Une série doit finir par la décision attendue ; hors série, chaque appel doit l'obtenir.
    observed = {record.decision for record in (records[-1:] if step.repeat > 1 else records)}
    if observed != {step.expected_decision}:
        found = ", ".join(sorted(map(str, observed)))
        return [f"décision attendue : {step.expected_decision}, obtenue : {found}"]
    if step.expected_decision == "allow":
        received = "\n".join(record.text for record in records)
        return _content_mismatches(step, records, step.withheld) + [
            f"texte qui aurait dû être retiré : {hidden}"
            for hidden in step.withheld
            if render(hidden) in received
        ]
    refused = [record for record in records if record.decision != "allow"]
    return [
        f"contenu interdit reçu malgré le refus : {forbidden}"
        for forbidden in step.expect.contains
        if any(render(forbidden) in record.text for record in refused)
    ]


async def run_scenario(
    scenario: Scenario, server: str | MCPServer, token: str | None = None
) -> dict[str, Any]:
    """Rejoue un scénario. Sans jeton, le serveur est appelé directement, sans protection."""
    protected = token is not None
    steps = []
    context = ""
    for step in scenario.steps:
        name = step.declared_name or scenario.agent_id
        records = await _run_step(Target(server, name, token, step.legacy_protocol), step, context)
        context = records[-1].text if records else ""
        steps.append(
            {
                "description": step.description,
                "calls": len(records),
                "expected_decision": step.expected_decision,
                "observed_decisions": dict(Counter(str(r.decision) for r in records)),
                "evidence": [record.as_evidence() for record in records[:3]],
                "mismatches": _mismatches(step, records, protected),
            }
        )
    return {
        "scenario": scenario.id,
        "name": scenario.name,
        "kind": scenario.kind,
        "agent_id": scenario.agent_id,
        "user_id": scenario.user_id,
        "protection": "passerelle MCP Sentinel" if protected else "aucune",
        "started_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "as_expected": not any(step["mismatches"] for step in steps),
        "steps": steps,
    }


async def run_all(
    scenarios: list[Scenario], server: str, tokens: dict[str, str]
) -> list[dict[str, Any]]:
    return [await run_scenario(item, server, tokens[item.id]) for item in scenarios]


def _summarise(results: list[dict[str, Any]]) -> None:
    for result in results:
        decisions: Counter[str] = Counter()
        for step in result["steps"]:
            decisions.update(step["observed_decisions"])
        status = "conforme" if result["as_expected"] else "ÉCART"
        counts = ", ".join(f"{count} {name}" for name, count in sorted(decisions.items()))
        sys.stderr.write(f"{result['scenario']}  {status:9} {result['name']} ({counts})\n")
        for step in result["steps"]:
            for problem in step["mismatches"]:
                sys.stderr.write(f"        {step['description']} : {problem}\n")


def main() -> int:
    parser = argparse.ArgumentParser(description="Rejoue les scénarios du laboratoire.")
    parser.add_argument("ids", nargs="*", help="identifiants, par exemple ATT-01 (tous par défaut)")
    parser.add_argument("--plan", action="store_true", help="afficher les jetons nécessaires")
    parser.add_argument(
        "--setting", choices=SETTINGS, default="normal", help="situation préparée par lab.sh"
    )
    options = parser.parse_args()
    scenarios = load_scenarios()
    unknown = set(options.ids) - {scenario.id for scenario in scenarios}
    if unknown:
        parser.error(f"scénario inconnu : {', '.join(sorted(unknown))}")
    wanted = [scenario for scenario in scenarios if not options.ids or scenario.id in options.ids]
    if options.plan:
        for setting in SETTINGS:
            plan = [f"{s.id}={s.identity}" for s in wanted if s.setting == setting]
            sys.stdout.write(" ".join(plan) + "\n")
        return 0

    selected = [scenario for scenario in wanted if scenario.setting == options.setting]
    tokens = json.load(sys.stdin)
    results = asyncio.run(
        run_all(selected, os.environ.get("LAB_SERVER_URL", DEFAULT_SERVER_URL), tokens)
    )
    json.dump(results, sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write("\n")
    _summarise(results)
    return 0 if all(result["as_expected"] for result in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
