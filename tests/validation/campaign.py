"""Mesure la protection sur des sessions inédites : erreurs de décision, d'alerte, durées.

Lancé par scripts/validate.sh. Une passerelle jetable juge les appels ; les quinze règles déployées
dans Splunk jugent ses événements, marqués « test » : ils n'ouvrent ni alerte ni incident.
"""

import argparse
import json
import os
import statistics
import time
from collections import Counter, defaultdict
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from backend.integrations.splunk.config import SplunkSettings
from tests.end_to_end.test_laboratory import COMPOSE, administer, approve_policy, run, sql
from tests.splunk.server import Splunk, administrator
from tests.validation.plan import Session, sessions

# Une pile jetable par mesure : deux mesures peuvent tourner en même temps.
PROJECT = os.environ.get("COMPOSE_PROJECT_NAME", "mcp-sentinel-validation")
REPORTS = Path("reports/validation")
# Au plus trente appels par minute et par agent, comme le permettent ses droits.
PAUSE_SECONDS = 2.0
# Documents sensibles que chaque agent peut lire, d'après policies/rego/mcp_sentinel/rights.
READABLE = {"agent-rh": {"salaires.csv"}, "agent-exploitation": {"plan-continuite.md"}}
# Règles qui comparent à un long passé, ou qui ne désignent aucune session.
NOT_MEASURED = {
    "MCP-009": "compare un agent à ses jours précédents",
    "MCP-010": "surveille les règles d'accès, pas une session",
    "MCP-011": "surveille la liste des serveurs",
    "MCP-012": "surveille les connexions refusées, sans session",
    "MCP-013": "surveille la définition des outils",
}


def compose(*arguments: str, given: str = "", timeout: float = 300) -> str:
    return run(*COMPOSE, *arguments, given=given, timeout=timeout, COMPOSE_PROJECT_NAME=PROJECT)


@contextmanager
def throwaway() -> Iterator[None]:
    """Une passerelle et une base neuves, reliées au Splunk déjà démarré."""
    try:
        compose("build", "--quiet", "gateway", "shipper", "simulator")
        approve_policy(PROJECT)
        compose("up", "--detach", "--wait", "gateway")
        compose("--profile", "siem", "up", "--detach", "--no-deps", "shipper")
        yield
    finally:
        profiles = [flag for name in ("siem", "lab", "admin") for flag in ("--profile", name)]
        compose(*profiles, "down", "--volumes")


def wait_until_delivered() -> None:
    pending = "SELECT count(*) FROM sentinel.event_outbox WHERE delivered_at IS NULL"
    for _ in range(90):
        if sql(pending, PROJECT) == "0":
            time.sleep(3)
            return
        time.sleep(1)
    raise TimeoutError("des événements ne sont pas arrivés dans Splunk")


def play(drawn: list[Session], pause: float) -> dict[str, list[dict[str, Any]]]:
    wanted = [f"{session.id}={':'.join(session.agent)}" for session in drawn]
    order = {
        "tokens": json.loads(
            administer("issue-tokens", "--by", "validation", *wanted, project=PROJECT)
        ),
        "sessions": [session.order() for session in drawn],
        "pause_seconds": pause,
    }
    simulator = ["run", "--rm", "--no-TTY", "--no-deps", "simulator"]
    module = ["python", "-m", "laboratory.agents.campaign"]
    played: dict[str, list[dict[str, Any]]] = json.loads(
        compose(*simulator, *module, given=json.dumps(order), timeout=1200)
    )
    return played


def alerts_by_session(splunk: Splunk, known: set[str], since: float) -> dict[str, set[str]]:
    """Règles qui désignent chaque session de la campagne, sans les essais précédents."""
    found: dict[str, set[str]] = defaultdict(set)
    for rule in splunk.rules:
        if rule in NOT_MEASURED:
            continue
        for alert in splunk.run_rule(rule, "test", index_earliest=f"{since:.0f}"):
            named = alert.get("session_id") or []
            for session in {named} if isinstance(named, str) else set(named):
                if session in known:
                    found[session].add(rule)
    return found


def spread(durations: list[float]) -> dict[str, float]:
    return {
        "appels": len(durations),
        "mediane_ms": round(statistics.median(durations), 1),
        "p95_ms": round(statistics.quantiles(durations, n=20, method="inclusive")[-1], 1),
        "maximum_ms": round(max(durations), 1),
    }


def judge(
    splunk: Splunk, drawn: list[Session], pause: float, since: float
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Joue des sessions, puis compare décisions et alertes à ce qui était attendu."""
    played = play(drawn, pause)
    wait_until_delivered()
    rows = sql("SELECT payload FROM sentinel.event_outbox", PROJECT)
    events = [json.loads(line) for line in rows.splitlines()]
    decisions = {e["correlation_id"]: e for e in events if e["event_type"] == "mcp_tool_decision"}
    executions = {e["correlation_id"]: e for e in events if e["event_type"] == "mcp_tool_execution"}
    signals: dict[str, set[str]] = defaultdict(set)
    for event in (*decisions.values(), *executions.values()):
        signals[event["correlation_id"]] |= {f["rule"] for f in event.get("detections") or ()}
    identities = {
        session.id: {
            decisions[record["correlation_id"]]["session_id"] for record in played[session.id]
        }
        for session in drawn
    }
    alerts = alerts_by_session(splunk, set().union(*identities.values()), since)
    details = []
    for session in drawn:
        records = played[session.id]
        details.append(
            {
                "session": session.id,
                "famille": session.family,
                "agent": session.agent[0],
                "alertes": sorted(set().union(*(alerts[name] for name in identities[session.id]))),
                "appels": [
                    {
                        "outil": call.tool,
                        "arguments": record["arguments"],
                        "attendu": call.expected,
                        "obtenu": record["decision"],
                        "motif": decisions[record["correlation_id"]].get("reason"),
                        "signaux": sorted(signals[record["correlation_id"]]),
                        "documents_retires": executions.get(record["correlation_id"], {}).get(
                            "withheld_resources"
                        )
                        or [],
                        "cle_exposee": record["leaked"],
                        "extraits_interdits": sorted(
                            set(record["sensitive_hits"]) - READABLE.get(session.agent[0], set())
                        ),
                        "duree_ms": record["duration_ms"],
                        "serveur_ms": executions.get(record["correlation_id"], {}).get(
                            "latency_ms"
                        ),
                    }
                    for call, record in zip(session.calls, records, strict=True)
                ],
            }
        )
    return summary(details), details


def summary(details: list[dict[str, Any]]) -> dict[str, Any]:
    calls = [call for session in details for call in session["appels"]]
    judged = [call for call in calls if call["attendu"] is not None]
    families: dict[str, Counter[str]] = defaultdict(Counter)
    for session in details:
        counts = families[session["famille"]]
        counts["sessions"] += 1
        # Un document retiré d'une recherche est un accès arrêté, même si l'appel est permis.
        stopped = any(
            call["obtenu"] != "allow" or call["documents_retires"] for call in session["appels"]
        )
        flagged = any(call["signaux"] for call in session["appels"])
        counts["arrêtées"] += stopped
        counts["signalées"] += flagged
        counts["avec alerte"] += bool(session["alertes"])
        counts["inaperçues"] += not (stopped or flagged or session["alertes"])
        counts["décisions inattendues"] += any(
            call["attendu"] not in {None, call["obtenu"]} for call in session["appels"]
        )
    refused = [call["duree_ms"] for call in calls if call["obtenu"] == "deny"]
    added = [call["duree_ms"] - call["serveur_ms"] for call in calls if call["serveur_ms"]]
    return {
        "sessions": len(details),
        "appels": len(calls),
        "appels_juges": len(judged),
        "decisions_inattendues": sum(call["attendu"] != call["obtenu"] for call in judged),
        "sessions_avec_alerte": sum(bool(session["alertes"]) for session in details),
        "cles_exposees": sum(call["cle_exposee"] for call in calls),
        "extraits_interdits": sum(bool(call["extraits_interdits"]) for call in calls),
        "familles": {name: dict(counts) for name, counts in families.items()},
        "alertes_par_regle": dict(Counter(r for s in details for r in s["alertes"]).most_common()),
        "refus": spread(refused) if len(refused) > 1 else None,
        "temps_ajoute_par_la_passerelle": spread(added) if len(added) > 1 else None,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--secrets", type=Path, required=True, help="dossier des secrets")
    parser.add_argument("--seed", type=int, default=20261226)
    options = parser.parse_args()
    settings = SplunkSettings.model_validate(
        {
            "hec_token": (options.secrets / "splunk_hec_token").read_text().strip(),
            "ca_file": options.secrets / "splunk_ca",
        }
    )
    started = datetime.now(UTC)
    report: dict[str, Any] = {
        "mesure_le": started.isoformat(timespec="seconds"),
        "tirage": options.seed,
        "regles_non_mesurees": NOT_MEASURED,
    }
    with administrator(options.secrets, settings.tls_context()) as splunk, throwaway():
        # Les sessions ordinaires d'abord : aucune alerte ne peut alors venir d'une attaque.
        for name, drawn in sessions(options.seed).items():
            pause = 0 if name == "rafales" else PAUSE_SECONDS
            report[name], report[f"details_{name}"] = judge(
                splunk, drawn, pause, started.timestamp()
            )
            print(name, json.dumps(report[name], ensure_ascii=False, indent=1))  # noqa: T201
    REPORTS.mkdir(parents=True, exist_ok=True)
    path = REPORTS / f"{datetime.now(UTC):%Y%m%dT%H%M%SZ}-campagne.json"
    path.write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"Rapport : {path}")  # noqa: T201


if __name__ == "__main__":
    main()
