# Guide Splunk

Splunk Enterprise reçoit les événements de la passerelle, exécute les règles de détection, lève les alertes
et sert à l'enquête. Il ne décide d'aucun appel : s'il s'arrête, la passerelle continue de protéger et garde
les événements jusqu'à son retour.

Les règles sont décrites dans [DETECTION_RULES.md](DETECTION_RULES.md).

## Installer

Splunk ne démarre qu'après acceptation de ses
[conditions générales](https://www.splunk.com/en_us/legal/splunk-general-terms.html), qui vous engagent.
Après lecture, retirer le `#` des lignes `SPLUNK_GENERAL_TERMS` et `SPLUNK_START_ARGS` dans `.env`.
L'essai de 60 jours commence au premier démarrage.

```powershell
wsl -d Ubuntu-24.04 -- bash scripts/setup-dev.sh                      # mots de passe, jeton HEC et certificat
wsl -d Ubuntu-24.04 -- docker compose --profile core --profile siem up --build
```

Le premier démarrage télécharge 2,2 Go, puis prend environ deux minutes. Fermer Chrome si la mémoire manque :
Splunk occupe environ 2,4 Go.

**Garder ce terminal ouvert.** Sans lui, WSL s'arrête, et les recherches planifiées avec lui. Les événements
ne sont pas perdus : les règles relisent sept jours au redémarrage.

## Se connecter

Adresse : <http://127.0.0.1:8000>, compte `admin`. Le mot de passe est créé sur votre PC et se lit ainsi :

```powershell
wsl -d Ubuntu-24.04 -- cat /home/sentinel/.config/mcp-sentinel/secrets/splunk_admin_password
```

Les heures sont affichées en UTC. Pour l'heure de Paris : menu du compte, **Préférences**, fuseau horaire.

Pour un analyste, créer un compte avec le rôle `mcp_analyst` : il cherche dans les six index du projet et ne
modifie rien.

## Tableaux de bord

Application **MCP Sentinel**. Chaque panneau exécute une recherche sur les données indexées ; la période se
choisit en haut de la page.

| Tableau de bord | Pour répondre à |
|---|---|
| 1. MCP Security Overview | Que se passe-t-il depuis 24 heures ? |
| 2. Threat Detection | Quelles attaques, quelles techniques MITRE ATLAS, quels agents ? |
| 3. MCP Activity Monitoring | Qui appelle quels outils, et à quel rythme ? |
| 4. SOC Investigation | Que s'est-il passé exactement ? |
| 5. Threat Intelligence | Que sait-on de ces attaques ailleurs, et comment s'en protéger ? |
| 6. Incident Response | Quels incidents et quelles réponses attendent un analyste, et où en sont les autres ? |

![Alertes par règle et par gravité](docs/captures/splunk-alertes.png)

*Panneau de « Threat Detection », exporté par Splunk le 26 décembre 2026 : 24 heures d'attaques de laboratoire.*

Pour enquêter, ouvrir le quatrième : cliquer sur une alerte affiche ses événements, cliquer sur un événement
déroule toute sa session. Changer un filtre referme l'enquête en cours. La colonne « Suivi » donne l'incident ouvert pour chaque alerte.

Les alertes se consultent aussi dans le menu **Alertes**, et dans **Activité > Alertes déclenchées**.

## Ce que contient chaque index

| Index | Contenu | Conservation |
|---|---|---|
| `mcp_gateway` | Appels autorisés sans signal important, listes d'outils | 90 jours, 1,5 Go |
| `mcp_security` | Refus, demandes d'approbation, événements de gravité moyenne ou plus | 90 jours, 1,5 Go |
| `mcp_detection` | Un événement par constat du moteur de sécurité | 90 jours, 500 Mo |
| `mcp_audit` | Jetons, approbations, règles d'accès, quarantaines | 1 an, 500 Mo |
| `mcp_incidents` | Alertes reçues, et suivi des [incidents](INCIDENT_RESPONSE.md) | 1 an, 500 Mo |
| `mcp_threat_intel` | Contexte MITRE ATLAS de chaque alerte, avec sa source | 90 jours, 500 Mo |

Un appel est dans `mcp_gateway` **ou** dans `mcp_security`, jamais dans les deux. Pour chercher sans se poser la
question ni compter deux fois un événement renvoyé, ouvrir la recherche **dans l'application MCP Sentinel** et
partir de ses macros, absentes ailleurs :

```spl
`mcp_calls` | stats count by agent_id decision
`mcp_detections` | stats count by attack_type
`mcp_alerts` | table _time gravite rule_name agent_id reason
`mcp_incident_list` | table incident_number gravite statut incident_title analyste
`mcp_events("agent_id=agent-stagiaire")` | sort 0 _time
```

Sens de chaque champ : [champs.md](splunk/documentation/champs.md).

Les événements ne contiennent ni la valeur des arguments, ni celle des réponses, ni aucun secret : seulement
des empreintes, des types, des tailles et des constats.

## Le trajet d'une alerte

1. La passerelle écrit l'événement dans PostgreSQL, avant d'exécuter l'appel.
2. L'expéditeur l'envoie à Splunk par HEC, en HTTPS, et attend l'accusé d'indexation.
3. Une règle planifiée le trouve, en cinq minutes environ, et lève une alerte.
4. Splunk prévient le récepteur. Ce message n'est pas signé : le récepteur n'en croit que le numéro de
   recherche, et relit le résultat lui-même.
5. L'alerte est inscrite une seule fois en base, puis renvoyée dans `mcp_incidents`. Splunk prévient de
   nouveau quand l'état de l'attaque (`alert_state`) change : une fois par demi-heure tant qu'elle dure, puis
   dix minutes après sa fin. L'alerte déjà inscrite est alors complétée.
6. Ce que MITRE ATLAS sait de ses techniques est écrit dans `mcp_threat_intel`, avec la source et les dates.
7. Une alerte grave ouvre un [incident](INCIDENT_RESPONSE.md), ou rejoint celui qui est ouvert sur le même agent.

| Panne | Effet |
|---|---|
| Splunk arrêté | La passerelle fonctionne. Les événements attendent, puis partent au retour de Splunk |
| Expéditeur arrêté | Même effet |
| Récepteur arrêté | Splunk garde l'alerte. Le récepteur la retrouve à son retour, puis toutes les 5 minutes |
| PC éteint | Les règles relisent sept jours à la reprise |
| Un service cesse d'écrire | Chaque service envoie un battement toutes les 5 minutes (`mcp_heartbeat`). Après 15 minutes sans rien, MCP-019 le signale |
| Une ligne de résultat illisible | Les autres alertes sont inscrites. La ligne perdue devient l'événement `mcp_alert_unreadable` |

## Le contexte MITRE ATLAS

[MITRE ATLAS](https://atlas.mitre.org) est le catalogue public des attaques contre l'IA. Pour chaque technique
reconnue, Splunk affiche son nom, le but de l'attaquant, les cas réels publiés et les parades. Les textes sont
ceux de MITRE, en anglais. **C'est un contexte pour comprendre, pas une preuve de compromission.**

- Les tableaux de bord lisent le catalogue du jour : les anciennes alertes sont expliquées aussi, sauf les
  MCP-015 d'avant le 2026-12-26, qui n'enregistraient aucune technique.
- `mcp_threat_intel` garde ce que l'on savait à la réception de l'alerte. Celles d'avant le
  2026-12-26 n'y sont pas : Splunk ne signale pas deux fois la même alerte.
- Le catalogue vaut 90 jours. Ensuite il sert encore, avec l'état « périmé ».

Pour le renouveler, relever la version et son empreinte SHA-256 sur la
[page des versions](https://github.com/mitre-atlas/atlas-data/releases), puis :

```powershell
wsl -d Ubuntu-24.04 -- bash scripts/update-atlas.sh VERSION EMPREINTE
wsl -d Ubuntu-24.04 -- docker compose --profile core --profile siem up -d --build
```

Splunk relit le fichier à la recherche suivante, sans redémarrer.

## Charger de nouvelles règles

Splunk ne relit entièrement ses règles, ses macros et ses tableaux de bord qu'au démarrage. Après une mise à
jour du dépôt, reconstruire les services ne suffit donc pas :

```powershell
wsl -d Ubuntu-24.04 -- docker compose --profile core --profile siem up -d --build
```

```powershell
wsl -d Ubuntu-24.04 -- docker compose --profile core --profile siem restart splunk
```

Les événements et les alertes sont conservés. Dans les minutes qui suivent, les règles jugent les sept
derniers jours : une règle nouvelle peut donc lever d'un coup des alertes sur des événements passés.

## Vérifier et dépanner

```powershell
wsl -d Ubuntu-24.04 -- docker compose run --rm admin delivery-status    # envoi vers Splunk
wsl -d Ubuntu-24.04 -- docker compose --profile siem ps                 # état des conteneurs
wsl -d Ubuntu-24.04 -- bash scripts/test-splunk.sh                      # règles, accès, attaques, tableaux de bord
```

| Symptôme | Cause probable |
|---|---|
| Splunk s'arrête aussitôt | Conditions non acceptées dans `.env` |
| `delivery-status` indique `suspended` | Jeton, index ou certificat refusé. Les événements sont conservés |
| Événements refusés | Lire le motif avec `delivery-status`, corriger, puis `admin retry-rejected --by VotreNom --reason "motif"` |
| Voyant de Splunk jaune ou rouge, motif `IOWait` | Disque très sollicité, par exemple pendant les tests ou la construction des images. Il doit revenir au vert ensuite |
| Alerte MCP-019 | Un service est arrêté, ou l'envoi vers Splunk est coupé : [fiche](incident_response/playbooks/service-silencieux.md) |
| Un tableau de bord est vide | Aucun appel sur la période : élargir la période, ou lancer `scripts/lab.sh` |
| Toute l'activité est refusée, avec l'alerte MCP-010 | Règles d'accès non approuvées ([README](README.md#modifier-les-règles-daccès)) |

## Sécurité

- Un seul port est ouvert, sur votre PC uniquement : 8000, l'interface Web. HEC (8088) et l'API (8089) restent
  sur un réseau Docker interne.
- L'interface Web est en HTTP. Elle n'est joignable que depuis ce PC.
- Le conteneur n'a pas d'accès à Internet, et l'envoi de statistiques à l'éditeur est coupé.
- HEC n'accepte que HTTPS, avec un certificat propre à votre installation. `SPLUNK_VERIFY_TLS` ne peut pas être
  désactivé.
- Le jeton HEC n'écrit que dans les six index du projet.
- Le compte du récepteur (`sentinel_reader`) lit le résultat des règles et aucun événement.
- Splunk n'envoie d'alertes qu'au récepteur ; toute autre adresse est refusée, et l'envoi par e-mail est fermé.
- L'application est montée en lecture seule depuis Git : une règle ne se modifie pas dans Splunk.

## Licence

| Licence | Limite | Effet |
|---|---|---|
| Essai, en cours | 500 Mo par jour, 60 jours | Toutes les fonctions du projet |
| Splunk Free, après l'essai | 500 Mo par jour | **Ni alertes, ni comptes** : les règles ne se déclenchent plus |
| Developer, gratuite | 10 Go par jour, 6 mois renouvelables | Toutes les fonctions. **À demander vous-même** sur [dev.splunk.com](https://dev.splunk.com/enterprise/dev_license/), étude jusqu'à trois jours |

- Consommation mesurée pendant une journée d'essais intensifs : 7,9 Mo, soit moins de 2 % du quota.
- Une alerte Splunk se déclenche à 70 % du quota. Il n'y a pas de blocage automatique de l'envoi.
- Date de fin : menu **Paramètres > Licences**.
- Ne jamais supprimer les volumes `splunk-etc` et `splunk-var` pour prolonger l'essai : ce serait contraire aux
  conditions, et les données seraient perdues.

Splunk Enterprise Security n'est pas utilisé.
