# Traiter un incident

Une alerte grave de Splunk ouvre un incident dans MCP Sentinel. Un analyste le prend en charge, l'examine, puis le clôt avec un verdict. Tout se lit dans Splunk, tableau de bord **6. Incident Response**.

## Du signal à la clôture

| Étape | Qui | Ce qui est écrit |
|---|---|---|
| Une règle SPL lève une alerte | Splunk | L'alerte, relue par MCP Sentinel |
| L'alerte est assez grave | MCP Sentinel | Un incident **nouveau** |
| D'autres alertes visent le même agent | MCP Sentinel | Elles rejoignent l'incident ouvert, dont la gravité monte si besoin |
| L'incident est pris en charge | un analyste | **En cours**, avec son nom |
| L'enquête avance | un analyste | Des observations |
| L'incident est compris | un analyste | **Clos**, avec un verdict et une conclusion |

Une attaque qui reprend après la clôture ouvre un nouvel incident, qui cite l'ancien.

## Commandes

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
| [Injection d'instructions](incident_response/playbooks/injection.md) | MCP-001, MCP-014 |
| [Accès interdit ou élévation de privilèges](incident_response/playbooks/acces-interdit.md) | MCP-002, MCP-003, MCP-006, MCP-008, MCP-012 |
| [Fuite de données ou de secret](incident_response/playbooks/fuite-de-donnees.md) | MCP-004, MCP-007 |
| [Activité excessive ou inhabituelle](incident_response/playbooks/activite-excessive.md) | MCP-005, MCP-009 |
| [Règles d'accès ou outil modifiés](incident_response/playbooks/regles-ou-outil-modifies.md) | MCP-010, MCP-011, MCP-013 |
| [Attaque en plusieurs étapes](incident_response/playbooks/attaque-en-plusieurs-etapes.md) | MCP-015 |

## Régler ce qui ouvre un incident

Le fichier [criteria.yaml](incident_response/criteria.yaml) fixe la gravité minimale (`high`), les exceptions par règle et la durée de regroupement (24 heures). Après l'avoir modifié :

```powershell
wsl -d Ubuntu-24.04 -- docker compose --profile core --profile siem up -d --build
```

Sous ce seuil, une alerte rejoint un incident déjà ouvert sur le même agent, mais n'en ouvre pas.

## Limites

- Les alertes reçues avant le 2026-12-26 n'ont pas d'incident. `open` permet d'en créer un.
- Personne n'est prévenu à l'ouverture : les notifications relèvent de la Phase 9.
- Le nom donné avec `--by` n'est pas vérifié : les commandes supposent un accès au PC. L'authentification des analystes viendra avec l'interface (Phase 10).
