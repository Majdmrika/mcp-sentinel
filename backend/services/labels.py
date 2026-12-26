"""Mots français des états, pour les commandes et les messages à l'analyste."""

SEVERITIES = {
    "critical": "critique",
    "high": "haute",
    "medium": "moyenne",
    "low": "faible",
    "informational": "information",
}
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
    "assigned": "attribué",
    "prioritized": "priorité choisie",
    "enriched": "contexte ajouté",
    "notified": "analyste prévenu",
    "proposed": "réponse proposée",
    "executed": "réponse exécutée",
    "declined": "réponse refusée",
}
RESPONSES = {"revoke_tokens": "révoquer les jetons de l'agent"}
DECISIONS = {None: "attend un accord", "approved": "approuvée", "refused": "refusée"}
