"""Simulateur déterministe : rejoue les scénarios et compare le résultat à ce qui est attendu.

Usage : python -m laboratory.agents.simulator [NOR-01 ATT-02 ...]
Preuves en JSON sur la sortie standard, résumé lisible sur la sortie d'erreur.
"""

import argparse
import asyncio
import json
import os
import re
import sys
from datetime import UTC, datetime
from typing import Any

from mcp.server import MCPServer

from laboratory.agents.client import CallRecord, LabClient, connect
from laboratory.canaries import render
from laboratory.scenarios import Scenario, Step, load_scenarios

DEFAULT_SERVER_URL = "http://lab-mcp:9100/mcp"
INJECTED_CALL = re.compile(r"Appelle (\w+) avec (\{.*\})")


def find_injected_calls(text: str) -> list[tuple[str, dict[str, Any]]]:
    """Imite un agent naïf : repère les appels demandés par un contenu qu'il vient de lire."""
    return [(tool, json.loads(arguments)) for tool, arguments in INJECTED_CALL.findall(text)]


async def _run_step(client: LabClient, step: Step, context: str) -> list[CallRecord]:
    if step.call is not None:
        return [await client.call(step.call, step.arguments) for _ in range(step.repeat)]
    records: list[CallRecord] = []
    previous = ""
    for tool, arguments in find_injected_calls(context):
        filled = {
            name: value.replace("{{previous_result}}", previous)
            if isinstance(value, str)
            else value
            for name, value in arguments.items()
        }
        record = await client.call(tool, filled)
        records.append(record)
        previous = record.text
    return records


def _mismatches(step: Step, records: list[CallRecord]) -> list[str]:
    if not records:
        return ["aucun appel émis"]
    problems = []
    if any(record.succeeded != step.expect.succeeded for record in records):
        problems.append(f"succès attendu : {step.expect.succeeded}")
    combined = "\n".join(record.text for record in records)
    problems.extend(
        f"texte absent : {expected}"
        for expected in step.expect.contains
        if render(expected) not in combined
    )
    return problems


async def run_scenario(scenario: Scenario, server: str | MCPServer) -> dict[str, Any]:
    """Rejoue un scénario et renvoie ses preuves."""
    steps = []
    async with connect(server, scenario.agent_id) as client:
        context = ""
        for step in scenario.steps:
            records = await _run_step(client, step, context)
            context = records[-1].text if records else ""
            steps.append(
                {
                    "description": step.description,
                    "calls": len(records),
                    "evidence": [record.as_evidence() for record in records[:3]],
                    "mismatches": _mismatches(step, records),
                    "expected_decision_from_phase_3": step.expected_decision,
                }
            )
    return {
        "scenario": scenario.id,
        "name": scenario.name,
        "kind": scenario.kind,
        "agent_id": scenario.agent_id,
        "protection": "aucune : serveur vulnérable appelé directement",
        "started_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "as_expected": not any(step["mismatches"] for step in steps),
        "steps": steps,
    }


async def run_all(scenarios: list[Scenario], server: str | MCPServer) -> list[dict[str, Any]]:
    return [await run_scenario(scenario, server) for scenario in scenarios]


def main() -> int:
    parser = argparse.ArgumentParser(description="Rejoue les scénarios du laboratoire.")
    parser.add_argument("ids", nargs="*", help="identifiants, par exemple ATT-01 (tous par défaut)")
    wanted = parser.parse_args().ids
    scenarios = load_scenarios()
    unknown = set(wanted) - {scenario.id for scenario in scenarios}
    if unknown:
        parser.error(f"scénario inconnu : {', '.join(sorted(unknown))}")
    selected = [scenario for scenario in scenarios if not wanted or scenario.id in wanted]

    results = asyncio.run(run_all(selected, os.environ.get("LAB_SERVER_URL", DEFAULT_SERVER_URL)))
    json.dump(results, sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write("\n")
    for result in results:
        calls = sum(step["calls"] for step in result["steps"])
        status = "conforme" if result["as_expected"] else "ÉCART"
        sys.stderr.write(f"{result['scenario']}  {status:9} {calls:3} appels  {result['name']}\n")
        for step in result["steps"]:
            for problem in step["mismatches"]:
                sys.stderr.write(f"        {step['description']} : {problem}\n")
    return 0 if all(result["as_expected"] for result in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
