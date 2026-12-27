# Traiter un incident

Une alerte grave de Splunk ouvre un incident dans MCP Sentinel. L'automatisation rassemble le contexte, prévient l'analyste et prépare une réponse. Un analyste prend l'incident en charge, décide, puis le clôt avec un verdict. Tout se fait dans la console, page **Incidents** : <http://127.0.0.1:8200/incidents>. Splunk en garde la trace, tableau de bord **6. Incident Response**.

## Du signal à la clôture

| Étape | Qui | Ce qui est écrit |
|---|---|---|
| Une règle SPL lève une alerte | Splunk | L'alerte, relue par MCP Sentinel |
| L'alerte est assez grave | MCP Sentinel | Un incident **nouveau** |
| D'autres alertes visent le même agent | MCP Sentinel | Elles rejoignent l'incident ouvert, dont la gravité monte si besoin |
| L'incident est rangé | MCP Sentinel, puis un analyste s'il n'est pas d'accord | Une priorité : P1 (immédiate), P2 (urgente), P3 (normale) ou P4 (basse) |
| L'incident est pris en charge, ou confié à quelqu'un | un analyste | **En cours**, avec le nom de la personne |
| L'enquête avance | un analyste | Des observations |
| L'incident est compris | un analyste | **Clos**, avec un verdict et une conclusion |

Une attaque qui reprend après la clôture ouvre un nouvel incident, qui cite l'ancien.

## Enquêter

La fiche d'un incident répond à trois questions, dans l'ordre :

1. **Quand ?** La chronologie place les alertes, les appels des sessions en cause et les gestes des analystes sur la même ligne de temps.
2. **Qui a demandé quoi ?** Le graphe relie agents, outils et ressources, avec ce que la passerelle a décidé.
3. **Quoi exactement ?** Les tableaux donnent chaque alerte et chaque appel.

« Enquêter sur cet agent » ouvre la même vue sur tout ce que l'agent a fait en 7 jours, au-delà de l'incident. La page Enquête suit de la même façon une personne, un outil ou une session. Des appels voisins dans le temps ne sont pas forcément liés : c'est l'analyste qui conclut.

## Commandes

La console suffit d'ordinaire. Les mêmes gestes en ligne de commande :

```powershell
wsl -d Ubuntu-24.04 -- docker compose run --rm admin incidents list
wsl -d Ubuntu-24.04 -- docker compose run --rm admin incidents show NUMÉRO
wsl -d Ubuntu-24.04 -- docker compose run --rm admin incidents take NUMÉRO --by VOTRE_NOM
wsl -d Ubuntu-24.04 -- docker compose run --rm admin incidents note NUMÉRO --by VOTRE_NOM --text "CE QUE VOUS AVEZ VU"
wsl -d Ubuntu-24.04 -- docker compose run --rm admin incidents close NUMÉRO --by VOTRE_NOM --verdict confirmed --summary "CONCLUSION"
wsl -d Ubuntu-24.04 -- docker compose run --rm admin incidents reopen NUMÉRO --by VOTRE_NOM --reason "MOTIF"
```

| Verdict | Sens |
|---|---|
| `confirmed` | Attaque réelle, réussie ou bloquée : la conclusion le précise |
| `false_positive` | L'activité était légitime |
| `exercise` | Attaque rejouée par le laboratoire ou les tests |
| `inconclusive` | Les faits ne permettent pas de trancher |

`list --closed` montre les derniers incidents clos. `open CLÉ --by NOM --reason MOTIF` ouvre un incident pour une alerte que les critères ont laissée : sa clé est la « Référence Splunk » (`alert_key`).

Un secret recopié par erreur dans une observation est masqué avant d'être enregistré.

## Ce que contient un incident

Titre, constat, gravité, agent, utilisateur, session, types d'attaque, événements associés, clé de l'alerte et numéro de la recherche Splunk, dates, outils et ressources visés, techniques MITRE ATLAS. `show` cite aussi les incidents plus anciens sur le même agent ou la même ressource.

## Fiches de réponse

| Fiche | Règles |
|---|---|
| [Injection d'instructions](incident_response/playbooks/injection.md) | MCP-001, MCP-014, MCP-023 |
| [Accès interdit ou élévation de privilèges](incident_response/playbooks/acces-interdit.md) | MCP-002, MCP-003, MCP-006, MCP-008, MCP-012, MCP-021 |
| [Fuite de données ou de secret](incident_response/playbooks/fuite-de-donnees.md) | MCP-004, MCP-007 |
| [Activité excessive ou inhabituelle](incident_response/playbooks/activite-excessive.md) | MCP-005, MCP-009 |
| [Règles d'accès ou outil modifiés](incident_response/playbooks/regles-ou-outil-modifies.md) | MCP-010, MCP-011, MCP-013, MCP-018 |
| [Attaque en plusieurs étapes](incident_response/playbooks/attaque-en-plusieurs-etapes.md) | MCP-015, MCP-022 |
| [Compte de la console visé ou mal utilisé](incident_response/playbooks/compte-de-la-console.md) | MCP-016, MCP-017, MCP-020 |
| [Service silencieux](incident_response/playbooks/service-silencieux.md) | MCP-019 |

## Ce que l'automatisation fait seule

| Scénario | Quand | Ce qu'il fait |
|---|---|---|
| [nouvel-incident](incident_response/workflows/nouvel-incident.yaml) | À l'ouverture | Ajoute le contexte (cas proches, techniques MITRE ATLAS), prévient l'analyste |
| [confiner-un-agent](incident_response/workflows/confiner-un-agent.yaml) | Secret exposé, élévation de privilèges, fuite ou attaque en plusieurs étapes, par un seul agent | **Propose** de révoquer ses jetons, prévient l'analyste |
| [incident-oublie](incident_response/workflows/incident-oublie.yaml) | Personne ne l'a pris en charge après 30 minutes | Rappelle l'incident, une fois |

Chaque scénario est joué une seule fois par incident, et tout ce qu'il fait apparaît dans l'historique.

```powershell
wsl -d Ubuntu-24.04 -- docker compose run --rm admin notifications
wsl -d Ubuntu-24.04 -- docker compose run --rm admin notifications --read --by VOTRE_NOM
```

## Approuver ou refuser une réponse

Une réponse préparée ne change rien tant qu'un humain ne l'a pas approuvée.

```powershell
wsl -d Ubuntu-24.04 -- docker compose run --rm admin responses list
wsl -d Ubuntu-24.04 -- docker compose run --rm admin responses approve NUMÉRO --by VOTRE_NOM --reason "MOTIF"
wsl -d Ubuntu-24.04 -- docker compose run --rm admin responses refuse NUMÉRO --by VOTRE_NOM --reason "MOTIF"
```

Approuver révoque aussitôt tous les jetons de l'agent. Pour le remettre en service, il faut lui en donner un nouveau ([README](README.md)). Une réponse dont l'incident est clos ne peut plus être approuvée.

## Régler ce qui ouvre un incident

Le fichier [criteria.yaml](incident_response/criteria.yaml) fixe la gravité minimale (`high`), les exceptions par règle et la durée de regroupement (24 heures). Après l'avoir modifié :

```powershell
wsl -d Ubuntu-24.04 -- docker compose --profile core --profile siem up -d --build
```

Sous ce seuil, une alerte rejoint un incident déjà ouvert sur le même agent, mais n'en ouvre pas.

## Limites

- Les alertes reçues avant le 2026-12-26 n'ont pas d'incident. `open` permet d'en créer un.
- Les messages à l'analyste restent dans MCP Sentinel et dans Splunk : aucun courriel n'est envoyé.
- Le nom donné avec `--by` n'est pas vérifié : les commandes supposent un accès au PC. Dans la console, chaque geste porte le nom du compte connecté.
