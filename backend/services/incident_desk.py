"""Commandes d'un analyste, ajoutées à ``backend.gateway.admin`` sous le nom ``incidents``.

incidents list [--closed]          incidents ouverts, les plus graves d'abord (--page N : la suite)
incidents show NUMÉRO              tout ce que l'on sait d'un incident
incidents take NUMÉRO              le prendre en charge
incidents note NUMÉRO              ajouter une observation
incidents close NUMÉRO             le clore, avec un verdict et une conclusion
incidents reopen NUMÉRO            le rouvrir
incidents open CLÉ                 en ouvrir un pour une alerte que les critères ont laissée

``responses`` : réponses préparées par l'automatisation, jamais exécutées sans accord.

responses list [--done]            réponses qui attendent un accord (--page N : la suite)
responses approve NUMÉRO           l'approuver, ce qui l'exécute aussitôt
responses refuse NUMÉRO            la refuser

notifications [--read --by NOM]    messages non lus ; avec --read, les marquer comme lus
"""

import argparse
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime

from sqlalchemy import RowMapping
from sqlalchemy.ext.asyncio import AsyncEngine

from backend.services import incidents, responses
from backend.services.incidents import Author, File, Verdict
from backend.services.labels import (
    ACTIONS,
    DECISIONS,
    RESPONSES,
    SEVERITIES,
    STATUSES,
    VERDICTS,
)
from backend.services.paging import MAX_PAGES, Page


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

    answers = commands.add_parser("responses", help="approuver ou refuser les réponses proposées")
    actions = answers.add_subparsers(dest="action", required=True)
    waiting = actions.add_parser("list", help="réponses qui attendent un accord")
    waiting.add_argument("--done", action="store_true", help="plutôt les dernières traitées")
    for action in (listing, waiting):
        action.add_argument(
            "--page", type=int, default=1, choices=range(1, MAX_PAGES + 1), metavar="N"
        )
    approve = actions.add_parser("approve", help="l'approuver, ce qui l'exécute aussitôt")
    refuse = actions.add_parser("refuse", help="la refuser")
    for action in (approve, refuse):
        action.add_argument("number", type=int, metavar="NUMÉRO")
        action.add_argument("--reason", required=True)
        action.add_argument("--by", required=True, help="nom de l'analyste, inscrit au journal")

    messages = commands.add_parser("notifications", help="messages non lus")
    messages.add_argument("--read", action="store_true", help="les marquer comme lus")
    messages.add_argument("--by", help="nom de l'analyste, avec --read")


async def answer(options: argparse.Namespace, engine: AsyncEngine, environment: str) -> str:
    """Commande ``responses``."""
    if options.action == "list":
        async with engine.connect() as connection:
            page = await responses.listing(
                connection, waiting=not options.done, number=options.page
            )
        lines = [
            f"{row['number']:>5}  incident {row['incident_number']}, {RESPONSES[row['kind']]}"
            f" {row['target']} : {row['outcome'] or DECISIONS[row['decision']]}\n"
            f"       {row['decision_reason'] or row['reason']}"
            for row in page.rows
        ]
        return "\n".join(lines or ["Aucune réponse."]) + "\n" + _place(page)
    author = Author(_required(options.by, "le nom de l'analyste", 64), "gateway_admin", environment)
    reason = _required(options.reason, "le motif")
    async with engine.begin() as connection:
        if options.action == "approve":
            outcome = await responses.approve(connection, options.number, author, reason)
            return f"Réponse {options.number} exécutée : {outcome}.\n"
        await responses.refuse(connection, options.number, author, reason)
    return f"Réponse {options.number} refusée.\n"


async def inbox(options: argparse.Namespace, engine: AsyncEngine) -> str:
    """Commande ``notifications``."""
    async with engine.begin() as connection:
        page = await responses.notifications(connection)
        if options.read and page.rows:
            reader = _required(options.by or "", "le nom de l'analyste", 64)
            oldest, newest = page.rows[-1], page.rows[0]
            await responses.mark_read(
                connection, reader, oldest["notification_id"], newest["notification_id"]
            )
    lines = [f"  {_when(row['created_at'])}  {row['message']}" for row in page.rows]
    if len(page.rows) < page.total:
        lines.append(f"  … et {page.total - len(page.rows)} messages plus anciens.")
    return "\n".join(lines or ["Aucun message."]) + "\n"


async def run(options: argparse.Namespace, engine: AsyncEngine, environment: str) -> str:
    """Commande ``incidents``."""
    if options.action == "list":
        async with engine.connect() as connection:
            state: incidents.State = "closed" if options.closed else "open"
            page = await incidents.listing(connection, state, options.page)
        return _listing(page.rows) + _place(page)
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


def _place(page: Page) -> str:
    """« Page 1 sur 3 », si tout ne tient pas à l'écran."""
    return f"Page {page.number} sur {page.last}, {page.total} en tout.\n" if page.last > 1 else ""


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
        f"  Priorité {incident['priority']}"
        f"{', choisie par un humain' if incident['priority_chosen'] else ', selon la gravité'}",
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
    if file.responses:
        lines += ["", "Réponses proposées"]
    lines += [
        f"  {row['number']} : {RESPONSES[row['kind']]} {row['target']},"
        f" {row['outcome'] or DECISIONS[row['decision']]}"
        for row in file.responses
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
