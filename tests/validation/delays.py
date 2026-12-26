"""Mesure le délai entre une attaque et son alerte, au rythme réel des règles planifiées de Splunk.

Lancé par scripts/validate.sh. Personne ne déclenche les règles : l'essai attend qu'elles passent.
Ces attaques sont visibles dans l'installation, comme toute attaque du laboratoire. Les incidents
qui ne contiennent qu'elles sont clos comme exercices.

MCP-007, MCP-008 et MCP-015 suivent un agent et n'alertent qu'une fois par épisode. Pour les
mesurer, le laboratoire doit être resté calme : une heure pour les deux dernières, un jour pour la
première.
"""

import argparse
import json
import time
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from laboratory.scenarios import load_scenarios
from tests.end_to_end.test_laboratory import administer, run, sql
from tests.validation.campaign import (
    PROJECT,
    REPORTS,
    compose,
    spread,
    throwaway,
    wait_until_delivered,
)

MAIN = "mcp-sentinel"
# Trois départs à des moments différents du cycle de cinq minutes des règles.
STARTS_SECONDS = (0, 100, 200)
# Une règle passe toutes les cinq minutes, MCP-009 tous les quarts d'heure.
PATIENCE_SECONDS = 400
AUTHOR = "essai automatique"


def at(moment: str) -> datetime:
    return datetime.fromisoformat(moment)


def attack(folder: Path, replays: int) -> None:
    """Rejoue les attaques qui ne demandent aucun changement de la pile."""
    wanted = [s.id for s in load_scenarios() if s.kind == "attack" and s.setting == "normal"]
    began = time.monotonic()
    for start in STARTS_SECONDS[:replays]:
        time.sleep(max(0.0, start - (time.monotonic() - began)))
        run(
            "bash",
            "scripts/lab.sh",
            *wanted,
            COMPOSE_PROJECT_NAME=PROJECT,
            LAB_REPORTS_DIR=str(folder),
        )


def journal() -> tuple[dict[str, datetime], dict[str, float]]:
    """Heure de chaque événement, et temps mis pour être indexé par Splunk."""
    rows = sql(
        "SELECT json_build_object('id', payload->>'event_id', 'at', payload->>'timestamp',"
        " 'delivered', delivered_at) FROM sentinel.event_outbox",
        PROJECT,
    )
    events = [json.loads(line) for line in rows.splitlines()]
    happened = {event["id"]: at(event["at"]) for event in events}
    sent = {
        event["id"]: (
            datetime.fromisoformat(event["delivered"]) - happened[event["id"]]
        ).total_seconds()
        for event in events
        if event["delivered"]
    }
    return happened, sent


def received(known: set[str]) -> list[dict[str, Any]]:
    """Alertes de l'installation qui reposent sur les événements de cet essai."""
    rows = sql(
        "SELECT json_build_object('key', a.alert_key, 'rule', a.rule_id, 'received', a.received_at,"
        " 'events', a.event_ids, 'incident', i.number, 'status', i.status,"
        " 'opened', i.opened_at, 'alerts', (SELECT count(*) FROM sentinel.incident_alerts o"
        " WHERE o.incident_id = i.incident_id))"
        " FROM sentinel.splunk_alerts a LEFT JOIN sentinel.incident_alerts l USING (alert_id)"
        " LEFT JOIN sentinel.incidents i USING (incident_id)"
        " WHERE a.received_at > now() - interval '1 hour'",
        MAIN,
    )
    alerts = [json.loads(line) for line in rows.splitlines()]
    return [alert for alert in alerts if known & set(alert["events"])]


def close_own_incidents(alerts: list[dict[str, Any]]) -> list[int]:
    """Clôt les incidents nés de cet essai, sauf ceux qui contiennent d'autres alertes."""
    mine: dict[int, int] = defaultdict(int)
    for alert in alerts:
        if alert["status"] == "new":
            mine[alert["incident"]] += 1
    totals = {alert["incident"]: alert["alerts"] for alert in alerts}
    own = sorted(number for number, count in mine.items() if count == totals[number])
    for number in own:
        closing = ("--verdict", "exercise", "--summary", "Attaque rejouée pour mesurer les délais")
        administer("incidents", "close", str(number), "--by", AUTHOR, *closing, project=MAIN)
    return own


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--secrets", type=Path, required=True, help=argparse.SUPPRESS)
    parser.add_argument("--replays", type=int, default=len(STARTS_SECONDS))
    options = parser.parse_args()
    with TemporaryDirectory() as folder, throwaway():
        attack(Path(folder), options.replays)
        wait_until_delivered()
        happened, sent = journal()
        compose("stop", "gateway")
        quiet_since = time.monotonic()
        alerts: list[dict[str, Any]] = []
        while time.monotonic() - quiet_since < PATIENCE_SECONDS:
            time.sleep(15)
            found = received(set(happened))
            if len(found) > len(alerts):
                quiet_since = time.monotonic()
            alerts = found
    delays: dict[str, list[float]] = defaultdict(list)
    for alert in alerts:
        # Compté depuis le dernier geste de l'attaque que l'alerte cite, celui qui l'a déclenchée.
        seen = [happened[event] for event in alert["events"] if event in happened]
        arrival = at(alert["received"])
        delays[alert["rule"]].append((arrival - max(seen)).total_seconds() * 1000)
    every = [delay for values in delays.values() for delay in values]
    report = {
        "mesure_le": datetime.now(UTC).isoformat(timespec="seconds"),
        "rejeux": options.replays,
        "evenements": len(happened),
        "envoi_vers_splunk": spread([delay * 1000 for delay in sent.values()]),
        "alertes": len(alerts),
        "de_l_attaque_a_l_alerte": spread(every),
        "par_regle": {
            rule: {"alertes": len(values), "maximum_ms": round(max(values))}
            for rule, values in sorted(delays.items())
        },
        "incidents_clos": close_own_incidents(alerts),
    }
    print(json.dumps(report, ensure_ascii=False, indent=1))  # noqa: T201
    REPORTS.mkdir(parents=True, exist_ok=True)
    path = REPORTS / f"{datetime.now(UTC):%Y%m%dT%H%M%SZ}-delais.json"
    path.write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
