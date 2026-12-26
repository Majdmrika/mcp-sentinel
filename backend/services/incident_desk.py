"""Commandes d'un analyste, ajoutées à ``backend.gateway.admin`` sous le nom ``incidents``.

incidents list [--closed]          incidents ouverts, les plus graves d'abord
incidents show NUMÉRO              tout ce que l'on sait d'un incident
incidents take NUMÉRO              le prendre en charge
incidents note NUMÉRO              ajouter une observation
incidents close NUMÉRO             le clore, avec un verdict et une conclusion
incidents reopen NUMÉRO            le rouvrir
incidents open CLÉ                 en ouvrir un pour une alerte que les critères ont laissée
"""

import argparse
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime

from sqlalchemy import RowMapping
from sqlalchemy.ext.asyncio import AsyncEngine

from backend.services import incidents
from backend.services.incidents import Author, File, Verdict

SEVERITIES = {"critical": "critique", "high": "haute", "medium": "moyenne", "low": "faible"}
STATUSES = {"new": "nouveau", "in_progress": "en cours", "closed": "clos"}
VERDICTS = {
    "confirmed": "attaque confirmée",
    "false_positive": "fausse alerte",
    "exercise": "exercice",
    "inconclusive": "sans conclusion",
}
ACTIONS = {
    "opened": "ouvert",
    "alert_added": "alerte ajoutée",
    "taken": "pris en charge",
    "noted": "note",
    "closed": "clos",
    "reopened": "rouvert",
}


def register(commands: "argparse._SubParsersAction[argparse.ArgumentParser]") -> None:
    parser = commands.add_parser("incidents", help="suivre et clore les incidents")
    actions = parser.add_subparsers(dest="action", required=True)
    listing = actions.add_parser("list", help="incidents ouverts, les plus graves d'abord")
    listing.add_argument("--closed", action="store_true", help="plutôt les derniers clos")
    show = actions.add_parser("show", help="tout ce que l'on sait d'un incident")
    take = actions.add_parser("take", help="le prendre en charge")
    note = actions.add_parser("note", help="ajouter une observation")
    close = actions.add_parser("close", help="le clore")
    reopen = actions.add_parser("reopen", help="le rouvrir")
    by_hand = actions.add_parser("open", help="en ouvrir un pour une alerte")
    for action in (show, take, note, close, reopen):
        action.add_argument("number", type=int, metavar="NUMÉRO")
    by_hand.add_argument("alert_key", metavar="CLÉ", help="champ alert_key de l'alerte")
    note.add_argument("--text", required=True)
    close.add_argument("--verdict", required=True, choices=[str(item) for item in Verdict])
    close.add_argument("--summary", required=True, help="ce qui s'est passé, et pourquoi clore")
    for action in (reopen, by_hand):
        action.add_argument("--reason", required=True)
    for action in (take, note, close, reopen, by_hand):
        action.add_argument("--by", required=True, help="nom de l'analyste, inscrit au journal")


async def run(options: argparse.Namespace, engine: AsyncEngine, environment: str) -> str:
    if options.action == "list":
        async with engine.connect() as connection:
            return _listing(await incidents.listing(connection, closed=options.closed))
    if options.action == "show":
        async with engine.connect() as connection:
            return _file(await incidents.read(connection, options.number))
    name = _required(options.by, "le nom de l'analyste", 64)
    author = Author(name, "gateway_admin", environment)
    async with engine.begin() as connection:
        if options.action == "open":
            reason = _required(options.reason, "le motif")
            number = await incidents.open_by_hand(
                connection, options.alert_key, incidents.load_criteria(), author, reason
            )
            return f"Incident {number} ouvert.\n"
        if options.action == "take":
            await incidents.take(connection, options.number, author)
            return f"Incident {options.number} pris en charge par {name}.\n"
        if options.action == "note":
            text = _required(options.text, "l'observation")
            await incidents.note(connection, options.number, author, text)
            return "Observation ajoutée.\n"
        if options.action == "reopen":
            reason = _required(options.reason, "le motif")
            await incidents.reopen(connection, options.number, author, reason)
            return f"Incident {options.number} rouvert.\n"
        verdict = Verdict(options.verdict)
        summary = _required(options.summary, "la conclusion")
        await incidents.close(connection, options.number, author, verdict, summary)
    return f"Incident {options.number} clos : {VERDICTS[verdict]}.\n"


def _required(value: str, what: str, longest: int = 2000) -> str:
    text = value.strip()
    if not 1 <= len(text) <= longest:
        raise incidents.IncidentError(f"{what} doit compter de 1 à {longest} caractères")
    return text


def _when(value: datetime) -> str:
    return f"{value.astimezone(UTC):%d/%m %H:%M}"


def _listing(rows: Sequence[RowMapping]) -> str:
    if not rows:
        return "Aucun incident.\n"
    lines = [
        f"{row['number']:>5}  {SEVERITIES[row['severity']]:<9} {STATUSES[row['status']]:<9}"
        f" {row['alerts']:>3} alerte(s)  {row['title']}"
        f"  ({VERDICTS[row['verdict']] if row['verdict'] else row['assignee'] or 'sans analyste'})"
        for row in rows
    ]
    return "\n".join(lines) + "\n"


def _together(alerts: Iterable[RowMapping], column: str) -> str:
    return ", ".join(sorted({str(name) for alert in alerts for name in alert[column]})) or "aucun"


def _file(file: File) -> str:
    incident, alerts = file.incident, file.alerts
    lines = [
        f"Incident {incident['number']} : {incident['title']}",
        f"  Gravité {SEVERITIES[incident['severity']]}, {STATUSES[incident['status']]},"
        f" suivi par {incident['assignee'] or 'personne'}",
        f"  Ouvert le {_when(incident['opened_at'])} par {incident['opened_by']}"
        f", dernière alerte le {_when(incident['last_alert_at'])} (UTC)",
    ]
    if incident["verdict"]:
        lines += [
            f"  Clos le {_when(incident['closed_at'])} par {incident['closed_by']} :"
            f" {VERDICTS[incident['verdict']]}",
            f"  Conclusion : {incident['summary']}",
        ]
    if incident["playbook"]:
        lines.append(f"  Que faire : incident_response/playbooks/{incident['playbook']}.md")
    lines += ["", "Indices"]
    for title, column in (
        ("Agents", "agents"),
        ("Utilisateurs", "users"),
        ("Serveurs", "servers"),
        ("Outils", "tools"),
        ("Ressources", "resources"),
        ("Types d'attaque", "attack_types"),
        ("MITRE ATLAS", "atlas_techniques"),
        ("Sessions", "sessions"),
    ):
        lines.append(f"  {title:<15} : {_together(alerts, column)}")
    lines += ["", "Alertes"]
    for alert in alerts:
        lines += [
            f"  {_when(alert['last_seen'])}  {SEVERITIES.get(alert['severity'], alert['severity'])}"
            f"  {alert['rule_id']} {alert['rule_name']}, {alert['event_count']} événement(s)",
            f"    {alert['evidence']}",
            f"    Splunk : alert_key={alert['alert_key']} ; recherche {alert['splunk_sid']}",
        ]
    lines += ["", "Historique"]
    lines += [
        f"  {_when(entry['recorded_at'])}  {ACTIONS[entry['action']]}, {entry['author']} :"
        f" {entry['text']}"
        for entry in file.entries
    ]
    lines += ["", "Incidents plus anciens en rapport"]
    for row in file.related:
        why = "même sujet" if row["same_subject"] else "même ressource"
        state = VERDICTS[row["verdict"]] if row["verdict"] else STATUSES[row["status"]]
        lines.append(f"  {row['number']} : {row['title']} ({why}, {state})")
    if not file.related:
        lines.append("  aucun")
    return "\n".join(lines) + "\n"
