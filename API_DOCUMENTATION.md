# API

MCP Sentinel offre deux API HTTP :

| API | Pour qui | Adresse |
|---|---|---|
| Passerelle | les agents IA | `http://gateway:8100/mcp`, sur le réseau Docker du laboratoire. Elle n'est pas ouverte sur le PC |
| Console | l'interface web, ou un script | `http://127.0.0.1:8200/api` |

## 1. Passerelle

Elle parle le [Model Context Protocol](https://modelcontextprotocol.io), version 2026-07-28 : un agent s'y connecte comme à n'importe quel serveur MCP, avec un jeton en plus. Les versions antérieures du protocole passent par les mêmes contrôles.

### Obtenir un jeton

```powershell
wsl -d Ubuntu-24.04 -- docker compose run --rm admin issue-tokens --by VOTRE_NOM essai=agent-accueil:alix.vauquelin
```

Le jeton lie un agent à la personne pour qui il agit. Il dure une heure, sauf avec `--minutes`, se révoque avec `revoke-tokens`, et n'est affiché qu'une fois.

### Appeler un outil

```http
POST /mcp HTTP/1.1
Host: gateway:8100
Authorization: Bearer LE_JETON
Content-Type: application/json
Accept: application/json, text/event-stream
MCP-Protocol-Version: 2026-07-28
Mcp-Method: tools/call
Mcp-Name: read_public_file

{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/call",
  "params": {
    "name": "read_public_file",
    "arguments": { "path": "guide-accueil.md" },
    "_meta": {
      "io.modelcontextprotocol/protocolVersion": "2026-07-28",
      "io.modelcontextprotocol/clientCapabilities": {},
      "io.modelcontextprotocol/clientInfo": { "name": "mon-agent", "version": "1.0" }
    }
  }
}
```

Les en-têtes `Mcp-Method` et `Mcp-Name` doivent dire la même chose que le corps. Un SDK MCP les pose tout seul.

### Lire la décision

La réponse est un résultat MCP ordinaire. Trois clés de `_meta` donnent la décision :

| Clé | Contenu |
|---|---|
| `mcp-sentinel/decision` | `allow`, `deny` ou `require_approval` |
| `mcp-sentinel/correlation-id` | identifiant de l'appel, à chercher dans Splunk |
| `mcp-sentinel/approval-id` | demande déposée, si un humain doit donner son accord |

Un refus a `isError: true` et un message volontairement vague. Le motif exact est dans le journal : le dire à l'agent aiderait un attaquant. Même permise, une réponse peut revenir avec des secrets masqués, un passage suspect retiré, ou des résultats de recherche en moins.

**Après un accord**, l'agent refait le même appel, avec les mêmes arguments. L'accord ne sert qu'une fois.

### Refus avant le protocole

| Code | Cause |
|---|---|
| 400 | en-têtes et corps en désaccord, ou requête mal formée |
| 401 | jeton absent, inconnu, expiré ou révoqué |
| 403, 421 | origine ou nom d'hôte inattendu |
| 405 | autre méthode que `POST` |
| 413 | corps de plus de 256 Kio |
| 429 | plus de 300 requêtes par minute pour un jeton, ou plus de 30 refus par minute pour une adresse |
| 503 | base de données indisponible |

`GET /health/live` et `GET /health/ready` ne demandent pas de jeton. La seconde répond 503 tant qu'un humain n'a pas approuvé les règles d'accès.

## 2. Console

### Se connecter

Un cookie de session, posé par `POST /api/session`, ouvre les autres adresses. Il dure 10 heures au plus, 30 minutes sans activité. Créer un compte : [README](README.md).

Une demande qui modifie quelque chose doit porter l'en-tête `Origin` de la console, comme le fait un navigateur. Sans lui, elle est refusée : une autre page ouverte sur le PC ne peut donc pas agir à la place de la personne connectée.

| Rôle | Peut |
|---|---|
| `viewer` | lire |
| `analyst` | lire, traiter les incidents, répondre aux demandes d'accord |
| `admin` | tout cela, approuver les règles d'accès et lever une quarantaine |

### Adresses

Description complète et à jour, générée par le code : `http://127.0.0.1:8200/api/openapi.json` (sauf en production). Elle s'ouvre dans tout outil qui lit OpenAPI 3.1.

| Méthode et adresse | Rôle | Effet |
|---|---|---|
| `GET /api/health/live` | aucun | le processus répond |
| `GET /api/health/ready` | aucun | la base est joignable et à jour |
| `POST /api/session` | aucun | se connecter : `name`, `password` |
| `GET /api/session` | `viewer` | la personne connectée |
| `DELETE /api/session` | aucun | se déconnecter |
| `GET /api/overview` | `viewer` | incidents, alertes, demandes en attente |
| `GET /api/overview/activity` | `viewer` | décisions au fil du temps et motifs de refus |
| `GET /api/alerts` | `viewer` | alertes ; filtres `period`, `severity`, `rule`, `agent`, `status`, `page` |
| `GET /api/alerts/{alert_id}` | `viewer` | une alerte |
| `GET /api/alerts/decisions` | `viewer` | décisions prises pour les appels à l'origine des alertes `alert` |
| `GET /api/events` | `viewer` | événements ; filtres `period`, `event_type`, `decision`, `severity`, `agent`, `tool`, `session`, `correlation`, `text`, `page` |
| `GET /api/monitoring` | `viewer` | agents, outils, quarantaines, jetons en service |
| `GET /api/monitoring/activity` | `viewer` | activité par agent et par outil |
| `GET /api/threats` | `viewer` | techniques MITRE ATLAS observées |
| `GET /api/incidents` | `viewer` | incidents ouverts ; `state=closed` pour les clos, `state=all` pour tous |
| `GET /api/incidents/{number}` | `viewer` | un incident et son histoire |
| `POST /api/incidents` | `analyst` | ouvrir un incident pour une alerte : `alert_key`, `reason` |
| `POST /api/incidents/{number}/take` | `analyst` | le prendre en charge |
| `POST /api/incidents/{number}/notes` | `analyst` | ajouter une observation : `text` |
| `POST /api/incidents/{number}/close` | `analyst` | le clore : `verdict`, `summary` |
| `POST /api/incidents/{number}/reopen` | `analyst` | le rouvrir : `reason` |
| `GET /api/responses` | `viewer` | réponses qui attendent un accord, ou traitées avec `done=true` |
| `POST /api/responses/{number}/approve` | `analyst` | l'approuver, **ce qui l'exécute aussitôt** : `reason` |
| `POST /api/responses/{number}/refuse` | `analyst` | la refuser : `reason` |
| `GET /api/notifications` | `viewer` | les 100 messages non lus les plus récents, et leur vrai nombre |
| `POST /api/notifications/read` | `analyst` | marquer comme lus ceux qui sont affichés : `since` et `up_to`, du plus ancien au plus récent |
| `GET /api/policies` | `viewer` | règles en service, droits de chaque agent, outils |
| `POST /api/policies/approve` | `admin` | approuver les règles lues : `fingerprint`, `password`, `reason` |
| `GET /api/approvals` | `viewer` | actions d'agents qui attendent un humain |
| `POST /api/approvals/{approval_id}` | `analyst` | répondre : `answer` (`granted`, `refused`), `reason` |
| `POST /api/quarantines/{tool}/release` | `admin` | lever la quarantaine d'un outil : `reason` |
| `GET /api/splunk` | `viewer` | état des liaisons avec Splunk |
| `GET /api/splunk/statistics` | `viewer` | contenu des index, délais, règles chargées |
| `GET /api/reports` | `viewer` | bilan de la période |
| `GET /api/reports/alerts.csv` | `viewer` | alertes, en CSV |
| `GET /api/reports/incidents.csv` | `viewer` | incidents, en CSV |

`verdict` vaut `confirmed`, `false_positive`, `exercise` ou `inconclusive`. `period` vaut `24h`, `7d` ou `30d` ; `all` en plus pour les alertes et les menaces.

### Erreurs

Le corps est toujours `{"detail": …}`.

| Code | Cause |
|---|---|
| 401 | pas de session, ou nom et mot de passe incorrects |
| 403 | rôle insuffisant, ou origine inattendue |
| 409 | geste impossible dans l'état actuel, comme clore un incident déjà clos |
| 413 | corps de plus de 64 Kio |
| 422 | champ absent, inconnu ou mal formé |
| 429 | trop d'essais de mot de passe : attendre une minute |
| 503 | Splunk ou OPA ne répond pas |

## 3. Liaisons internes

Elles restent sur les réseaux Docker privés et ne sont pas faites pour d'autres usages.

| De | Vers | Contenu |
|---|---|---|
| MCP Sentinel | Splunk, HTTP Event Collector, en HTTPS | les événements ; sens de chaque champ : [champs.md](splunk/documentation/champs.md) |
| Splunk | `POST http://alerts:8300/alerts` | le numéro d'une recherche qui a levé une alerte ; MCP Sentinel relit ensuite l'alerte dans Splunk |
| Passerelle | OPA | la question posée à chaque appel ; règles : `policies/rego/` |
