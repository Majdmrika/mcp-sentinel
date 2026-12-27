# Champs des événements

Tous les modules utilisent le même schéma, défini dans `backend/gateway/events.py` (`schema_version` 1). Splunk
lit ces champs directement dans le JSON. Un champ sans objet pour un événement est absent.

Deux tests gardent cette page exacte : l'un la compare au code, l'autre aux champs réellement extraits par Splunk.

## Sur tous les événements

| Champ | Sens |
|---|---|
| `schema_version` | Version de ce schéma |
| `event_id` | Identifiant unique. Un événement renvoyé garde le même : c'est la clé du dédoublonnage |
| `timestamp` | Heure du fait, en UTC, à la microseconde. Splunk la reprend dans `_time` |
| `event_type` | Ce qui s'est passé ([liste](../../ARCHITECTURE.md#6-événements-et-ingestion-splunk)) |
| `severity` | `informational`, `low`, `medium`, `high` ou `critical` |
| `source_component` | Module d'origine : `mcp_gateway`, `security_engine`, `gateway_admin`, `alert_receiver`, `automation`, `console` |
| `environment` | Installation d'origine. Les valeurs `test-…` viennent des tests et sont exclues des règles |
| `correlation_id` | Relie tous les événements d'un même appel |

## Qui

| Champ | Sens | Fiable |
|---|---|---|
| `agent_id` | Agent, lu dans son jeton | oui |
| `user_id` | Personne pour qui l'agent agit, lue dans le jeton | oui |
| `token_id` | Référence du jeton, jamais le jeton | oui |
| `session_id` | Session attribuée par la passerelle | oui |
| `source_address` | Adresse réseau de l'appelant | oui |
| `operator` | Auteur du geste : la personne connectée à la console, ou le nom donné à une commande d'administration | vérifié si `source_component=console`, sinon déclaré |
| `console_user` | Compte de la console concerné. Vide si le nom essayé n'existe pas | vérifié |
| `console_action` | Geste refusé par la console : méthode et route, comme `POST /api/policies/approve`. Origine inattendue : l'adresse demandée, réduite à des caractères sûrs | vérifié, sauf si l'origine est inattendue |
| `request_origin` | Page web qui a demandé ce geste à la place de la console | **non** |
| `trial` | Demande imaginée par un administrateur pour lire l'avis des règles : `trial.agent`, `trial.user`, `trial.tool`, `trial.resource`, `trial.decision`, `trial.reason`. Aucun agent n'a rien demandé | vérifié |
| `declared_client` | Nom que l'agent se donne | **non** |
| `client_trace_id` | Identifiant de trace fourni par l'agent | **non** |

## Quoi

| Champ | Sens |
|---|---|
| `mcp_server` | Serveur MCP protégé |
| `tool_name` | Outil demandé. Une suite de caractères qui ressemble à une clé y est masquée |
| `resource` | Ressource visée, masquée de la même façon |
| `resource_sensitivity` | `public`, `internal`, `sensitive` ou `critical` |
| `args_hash` | Empreinte des arguments : reconnaît deux appels identiques sans montrer leur contenu |
| `args_shape` | Nom, type et taille de chaque argument, par exemple `path = str(16)`. `[inconnus]` compte les arguments absents du schéma |
| `tool_definition_hash` | Empreinte de la définition approuvée de l'outil |
| `observed_definition_hash` | Empreinte annoncée par le serveur, quand elle diffère. Pour une liste d'outils modifiée, empreinte de l'écart |
| `tools_added`, `tools_removed` | Outils que le serveur annonce sans qu'ils soient au catalogue, et outils du catalogue qu'il n'annonce plus. Cinquante noms au plus |

## Décision et résultat

| Champ | Sens |
|---|---|
| `decision` | `allow`, `deny` ou `require_approval` |
| `decision_source` | Qui a tranché : `opa`, `gateway_controls`, `gateway_transport`, `security_engine` ou `human` |
| `reason` | Motif de la décision (`backend/core/verdicts.py`), libellé d'un jeton, ou constat d'une alerte |
| `attack_type` | Famille d'attaque supposée |
| `policy_id`, `policy_hash` | Version des règles d'accès en service |
| `approved_policy_hash` | Dernière version approuvée par un humain |
| `approval_id` | Demande d'approbation concernée |
| `outcome` | Exécution : `success`, `tool_error`, `withheld` (réponse retenue), `inspection_failed`, `timeout`, `upstream_error`. Liste d'outils et renvoi d'événements : nombre d'éléments |
| `response_length` | Taille de la réponse, en caractères |
| `returned_resources` | Recherche : documents dont un extrait a été rendu à l'agent |
| `withheld_resources` | Recherche : documents trouvés mais retirés, car l'agent n'a pas le droit de les lire. Il n'en est pas informé |
| `latency_ms` | Durée de l'appel au serveur MCP, inspection comprise, en millisecondes |
| `http_status`, `error_code` | Codes HTTP et MCP rendus lors d'un refus à la porte d'entrée |

## Détection

| Champ | Sens |
|---|---|
| `engine_version` | Version du moteur de sécurité |
| `risk_score` | Risque de l'appel, de 0 à 100 |
| `detections` | Constats : `rule`, `title`, `points`, `confidence`, `evidence`. Les indices ne citent jamais le texte inspecté |
| `atlas_techniques` | Techniques MITRE ATLAS associées |

Dans `mcp_detection`, chaque constat devient un événement, avec trois champs propres :

| Champ | Sens |
|---|---|
| `detection` | Le constat, avec les mêmes sous-champs |
| `parent_event_id` | Événement où il a été relevé |
| `parent_event_type` | Type de cet événement |

## Alertes

| Champ | Sens |
|---|---|
| `alert_id` | Numéro de l'alerte dans MCP Sentinel |
| `alert_key` | Règle et entité, par exemple `MCP-006:<session>`. Une seule alerte par clé |
| `alert_status` | Toujours `new` à la réception. Le suivi se lit dans l'incident |
| `rule_id` | Règle SPL, de `MCP-001` à `MCP-023` |
| `related_events` | `event_id` des événements qui ont déclenché la règle |

## Incidents

Dans `mcp_incidents`, un événement par geste : ouverture, alerte ajoutée, prise en charge, attribution, priorité, note, clôture,
réouverture, et ce que fait l'automatisation. Chacun porte l'état de l'incident après ce geste. Le plus grand `incident.revision` donne donc l'état
actuel. `reason` porte le constat de l'alerte, ou ce que l'analyste a écrit.

| Champ | Sens |
|---|---|
| `incident` | L'incident, avec les sous-champs ci-dessous |

| Sous-champ | Sens |
|---|---|
| `incident.id`, `incident.number` | Identifiant, et numéro utilisé par les commandes |
| `incident.revision` | Rang du geste depuis l'ouverture |
| `incident.action`, `incident.author` | `opened`, `alert_added`, `taken`, `assigned`, `prioritized`, `noted`, `closed` ou `reopened` ; pour l'automatisation, `enriched`, `notified` ou `proposed` ; pour la réponse d'un humain, `executed` ou `declined`. Et qui l'a fait |
| `incident.title`, `incident.subject` | Titre, et ce que l'incident désigne : `agent:`, `server:`, `account:` (compte de la console) ou `rule:` |
| `incident.status`, `incident.severity`, `incident.assignee` | `new`, `in_progress` ou `closed` ; gravité la plus haute de ses alertes ; analyste |
| `incident.priority` | `P1` à `P4` : choisie par un humain, sinon tirée de la gravité |
| `incident.verdict` | `confirmed`, `false_positive`, `exercise` ou `inconclusive`, une fois clos |
| `incident.playbook` | Fiche de réponse : `incident_response/playbooks/` |
| `incident.opened_at`, `incident.closed_at` | Dates d'ouverture et de clôture |
| `incident.attack_types`, `incident.tools`, `incident.resources` | Indices de l'alerte ajoutée par ce geste |
| `incident.workflow` | Scénario à l'origine du geste : `incident_response/workflows/` |
| `incident.response.number`, `incident.response.kind`, `incident.response.target` | Réponse concernée, action et cible |
| `incident.response.status` | `waiting`, `executed` ou `refused` |

`mcp_workflow_failed` signale un scénario illisible, ou un incident que l'automatisation n'a pas pu traiter
après trois essais. `reason` dit lequel.

## Contexte MITRE ATLAS

Dans `mcp_threat_intel`, un événement par alerte et par technique, écrit à la réception de l'alerte.
Il explique l'alerte, il ne prouve pas une compromission.

| Champ | Sens |
|---|---|
| `threat` | Le contexte, avec les sous-champs ci-dessous |

| Sous-champ | Sens |
|---|---|
| `threat.status` | `current` ; `expired` : catalogue à renouveler ; `unknown` : technique absente du catalogue ; `unavailable` : catalogue illisible |
| `threat.technique_id`, `threat.technique_name`, `threat.tactics` | Technique ATLAS et but recherché par l'attaquant |
| `threat.maturity` | `Realized` : vue dans une attaque réelle ; `Demonstrated` ; `Feasible` |
| `threat.case_count`, `threat.incident_count` | Cas publiés, sous-techniques comprises, et ceux qui sont des attaques réelles |
| `threat.attack_id` | Technique MITRE ATT&CK équivalente, si elle existe |
| `threat.source`, `threat.source_version`, `threat.url` | D'où vient l'information |
| `threat.published`, `threat.retrieved`, `threat.expires` | Dates de publication, de récupération et de péremption |

## Événements anciens

Le journal de développement contient des événements antérieurs à la Phase 5 : `decision_source` y vaut
`gateway_access_policy` et `policy_id` commence par `access:`.
