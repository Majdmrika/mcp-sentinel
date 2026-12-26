/** Mots français de l'interface. Un code inconnu est montré tel quel, jamais caché. */

export const SEVERITIES: Record<string, string> = {
  critical: "critique",
  high: "haute",
  medium: "moyenne",
  low: "faible",
  informational: "information",
};
/** De la plus grave à la moins grave. */
export const SEVERITY_ORDER = ["critical", "high", "medium", "low"] as const;

export const DECISIONS: Record<string, string> = {
  allow: "autorisé",
  require_approval: "approbation demandée",
  deny: "refusé",
};

export const STATUSES: Record<string, string> = {
  new: "nouveau",
  in_progress: "en cours",
  closed: "clos",
};

export const PRIORITIES: Record<string, string> = {
  P1: "P1, immédiate",
  P2: "P2, urgente",
  P3: "P3, normale",
  P4: "P4, basse",
};

/** Couleurs d'une gravité dans un graphique. */
export const SEVERITY_COLORS = {
  critical: "bg-critical",
  high: "bg-high",
  medium: "bg-medium",
  low: "bg-low",
} as const;

export const VERDICTS: Record<string, string> = {
  confirmed: "attaque confirmée",
  false_positive: "fausse alerte",
  exercise: "exercice",
  inconclusive: "sans conclusion",
};

export const ENTRY_ACTIONS: Record<string, string> = {
  opened: "Ouvert",
  alert_added: "Alerte ajoutée",
  taken: "Pris en charge",
  noted: "Note",
  closed: "Clos",
  reopened: "Rouvert",
  assigned: "Attribué",
  prioritized: "Priorité choisie",
  enriched: "Contexte ajouté",
  notified: "Analyste prévenu",
  proposed: "Réponse proposée",
  executed: "Réponse exécutée",
  declined: "Réponse refusée",
};

export const RESPONSES: Record<string, string> = {
  revoke_tokens: "Révoquer les jetons de l'agent",
};

export const REASONS: Record<string, string> = {
  permitted: "action permise",
  approval_required: "accord humain nécessaire",
  unknown_agent: "agent inconnu",
  unknown_user: "utilisateur inconnu",
  user_not_permitted: "utilisateur non permis pour cet agent",
  invalid_request: "demande incomplète",
  forbidden_operation: "opération interdite",
  tool_not_permitted: "outil non permis",
  resource_not_permitted: "ressource non permise",
  clearance_too_low: "document trop sensible",
  no_matching_rule: "aucune règle ne le permet",
  policy_unavailable: "règles d'accès indisponibles",
  policy_not_approved: "règles d'accès non approuvées",
  catalog_unavailable: "catalogue d'outils indisponible",
  upstream_unavailable: "serveur MCP indisponible",
  quota_exceeded: "trop d'appels",
  tool_not_in_catalog: "outil absent du catalogue",
  tool_quarantined: "outil en quarantaine",
  tool_list_changed: "liste d'outils modifiée",
  tool_list_restored: "liste d'outils rétablie",
  invalid_arguments: "arguments invalides",
  invalid_resource_name: "nom de fichier non accepté",
  unsafe_resource_name: "nom de ressource dangereux",
  risk_too_high: "risque trop élevé",
  risk_requires_approval: "risque à faire approuver",
  detection_unavailable: "analyse de sécurité indisponible",
  approved_by_human: "approuvé par un humain",
  refused_by_human: "refusé par un humain",
  too_many_approvals: "trop de demandes en attente",
  malformed_token: "jeton mal formé",
  unknown_token: "jeton inconnu",
  revoked_token: "jeton révoqué",
  expired_token: "jeton expiré",
  wrong_audience: "jeton prévu pour un autre serveur",
  token_without_user: "jeton sans utilisateur",
  protocol_error: "requête MCP invalide",
  too_many_requests: "trop de requêtes",
};

export const EVENT_TYPES: Record<string, string> = {
  mcp_tool_decision: "Décision sur un appel",
  mcp_tool_execution: "Exécution d'un outil",
  mcp_detection: "Signal du moteur de sécurité",
  mcp_tools_listed: "Liste des outils",
  mcp_authentication_failed: "Jeton refusé",
  mcp_request_rejected: "Requête rejetée",
  mcp_requests_throttled: "Requêtes freinées",
  mcp_tool_quarantined: "Outil mis en quarantaine",
  mcp_tool_released: "Outil libéré",
  mcp_tool_list_changed: "Liste d'outils modifiée",
  mcp_policy_changed: "Règles modifiées",
  mcp_policy_approved: "Règles approuvées",
  mcp_policy_tried: "Règle essayée",
  mcp_approval_requested: "Approbation demandée",
  mcp_approval_granted: "Approbation accordée",
  mcp_approval_refused: "Approbation refusée",
  mcp_alert_received: "Alerte reçue",
  mcp_alert_enriched: "Contexte ajouté",
  mcp_alert_unreadable: "Alerte illisible",
  mcp_incident_opened: "Incident ouvert",
  mcp_incident_updated: "Incident complété",
  mcp_incident_closed: "Incident clos",
  mcp_workflow_failed: "Automatisation en échec",
  mcp_events_requeued: "Événements renvoyés",
  mcp_token_issued: "Jeton créé",
  mcp_token_revoked: "Jeton révoqué",
  mcp_console_login: "Connexion à la console",
  mcp_console_login_failed: "Connexion refusée",
  mcp_console_account_changed: "Compte de la console modifié",
  mcp_console_refused: "Geste refusé",
  mcp_heartbeat: "Service en marche",
};

export const OPERATIONS: Record<string, string> = {
  list: "lister",
  search: "chercher",
  read: "lire",
  execute: "agir (simulation)",
};

export const SENSITIVITIES: Record<string, string> = {
  public: "public",
  internal: "interne",
  sensitive: "sensible",
  critical: "critique",
};

export const ROLES: Record<string, string> = {
  viewer: "lecture",
  analyst: "analyste",
  admin: "administration",
};

export const GATEWAY_CHECKS: Record<string, string> = {
  database: "Base de données",
  policy: "Règles d'accès approuvées",
  tools: "Serveur MCP du laboratoire",
};

export const SERVICES: Record<string, string> = {
  mcp_gateway: "Passerelle MCP",
  opa: "Moteur de règles",
  database: "Base de données",
  console: "Console",
  alert_receiver: "Réception des alertes",
  shipper: "Envoi vers Splunk",
  splunk_search: "Recherche Splunk",
  splunk_hec: "Réception Splunk (HEC)",
};

export const MATURITIES: Record<string, string> = {
  Realized: "attaque réelle",
  Demonstrated: "démontrée",
  Feasible: "jugée possible",
};

export const PERIODS: Record<string, string> = {
  "24h": "24 heures",
  "7d": "7 jours",
  "30d": "30 jours",
  all: "Tout",
};

export function word(words: Record<string, string>, code: string | null | undefined): string {
  if (!code) return "–";
  return words[code] ?? code;
}

/** « agent:agent-rh » : le sujet d'un incident, lisible. */
export function subject(value: string): string {
  const [kind = "", ...name] = value.split(":");
  const known: Record<string, string> = { agent: "agent ", account: "compte " };
  return name.length > 0 ? `${known[kind] ?? ""}${name.join(":")}` : value;
}

export const ATTACKS: Record<string, string> = {
  abnormal_behavior: "comportement anormal",
  authentication_anomaly: "authentification anormale",
  confidential_data_exposure: "document confidentiel exposé",
  control_bypass: "contournement des contrôles",
  control_tampering: "contrôle visé",
  data_exfiltration: "fuite de données",
  excessive_calls: "appels excessifs",
  indirect_prompt_injection: "injection indirecte",
  path_traversal: "sortie de dossier",
  personal_data_exposure: "données personnelles exposées",
  policy_tampering: "règles modifiées",
  privilege_escalation: "élévation de privilèges",
  prompt_injection: "injection de prompt",
  repeated_violations: "refus répétés",
  secret_exposure: "secret exposé",
  tool_poisoning: "outil empoisonné",
  unauthorized_agent: "agent inconnu",
  unauthorized_resource: "ressource interdite",
  unauthorized_tool: "outil interdit",
  unauthorized_user: "utilisateur non permis",
};
