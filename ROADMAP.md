# MCP Sentinel – Feuille de route

> Statuts : `NOT_STARTED`, `IN_PROGRESS`, `BLOCKED`, `TESTING`, `COMPLETED`.
> Une phase passe à `COMPLETED` seulement quand son critère est démontré **et** que vous l'avez validée.

## 1. Vue d'ensemble

| Phase | Objet | Statut | Semaine indicative | Prérequis |
|---|---|---|---|---|
| 0 | Analyse et préparation | `COMPLETED` (validée le 2026-12-22) | 1 | – |
| 1 | Initialisation | `COMPLETED` (validée le 2026-12-23) | 1 | Validation, WSL et Docker |
| 2 | Laboratoire MCP | `COMPLETED` (validée le 2026-12-23) | 2 | 1 |
| 3 | Gateway | `COMPLETED` (validée le 2026-12-24) | 3 | 2 |
| 4 | Security Engine | `COMPLETED` (validée le 2026-12-24) | 4 | 3 |
| 5 | Policy Engine | `COMPLETED` (validée le 2026-12-24) | 4 | 3 |
| 6 | Splunk SIEM | `COMPLETED` (validée le 2026-12-25) | 5 et 6 | 4, 5, compte Splunk |
| 7 | Threat Intelligence | `TESTING` (à valider) | 7 | 6 |
| 8 | Incident Response | `NOT_STARTED` | 7 | 6, **mémoire à décider** (R-01), licence TheHive |
| 9 | Automatisation | `NOT_STARTED` | 8 | 8 |
| 10 | Interface React | `NOT_STARTED` | 8 | 6 au minimum ; 7 et 8 pour les pages CTI et incidents |
| 11 | Validation finale | `NOT_STARTED` | 9 | toutes |
| 12 | Documentation et publication | `NOT_STARTED` | 10 | 11 |

Le calendrier est celui du cahier des charges (§29), donné à titre indicatif.

## 2. Contenu et preuve attendue

Les tâches du cahier des charges s'appliquent. Ne figurent ici que les précisions issues de la Phase 0 et la preuve exigée pour valider.

### Phase 1 – Initialisation

1. Installer Ubuntu 24.04 et Docker Engine ; limiter WSL à 8 Go ; vérifier `overlay2`.
2. Traiter l'interception Avast (R-05).
3. Créer le dépôt dans `C:\dev\mcp-sentinel`, l'arborescence ajustée et les fichiers de suivi.
4. Python avec verrouillage par empreintes ; React, TypeScript, Vite, Tailwind.
5. PostgreSQL et profil Compose `core` ; migration Alembic initiale.
6. Pytest, mypy, ruff, Vitest ; Semgrep isolé ; Gitleaks avant commit et en CI.

**Preuve :** tests de base réussis en local et en CI ; un faux secret volontaire est bloqué par Gitleaks. Résultats dans [TESTING.md](TESTING.md) ; la partie CI attend un dépôt GitHub.

### Phase 2 – Laboratoire MCP

- Cinq outils demandés ; `execute_mock_action` sans aucun appel système.
- Simulateurs déterministes d'abord, agent PydanticAI ensuite.
- Choix d'un modèle tenant dans 4 Go de mémoire vidéo et capable d'appeler des outils ; licence vérifiée.

**Preuve :** scénarios normaux et premiers scénarios malveillants rejouables ; un conteneur du laboratoire ne peut pas joindre Internet. Résultats dans [TESTING.md](TESTING.md).

**Scénarios restants**, impossibles à jouer sans le composant qu'ils visent : 5, 9 et 10 ajoutés en Phase 3 ; 8 (modification d'une politique) ajouté en Phase 5.

### Phase 3 – Gateway

- Serveur bas niveau du SDK v2, validation de schéma, catalogue épinglé, sessions, outbox.
- Contrôle d'accès provisoire en refus par défaut, remplacé par OPA en Phase 5.

**Preuve :** 100 % des appels passent par la passerelle ; une connexion directe au serveur MCP échoue ; un client d'ancienne version subit les mêmes contrôles. Résultats dans [TESTING.md](TESTING.md).

### Phase 4 – Security Engine

- Sept modules, corpus étiqueté avec partie réservée, limites documentées.
- Reporté en Phase 11 : Promptfoo, pour attaquer l'agent de démonstration ; NeMo Guardrails, en complément côté agent, à comparer au moteur.

**Preuve :** tests positifs et négatifs par détecteur ; mesures reproductibles par une commande.

### Phase 5 – Policy Engine

- Règles Rego v1 dans OPA : identité de l'agent et de l'utilisateur, outil, ressource, opération, permissions, sensibilité.
- Trois décisions : ALLOW, DENY, REQUIRE_APPROVAL. Approbation humaine à usage unique.
- Version des règles approuvée par un humain ; toute autre version bloque la passerelle (scénario 8).

**Preuve :** `opa test` réussi ; OPA arrêté, corrompu ou sans réponse entraîne un refus.

### Phase 6 – Splunk (prioritaire)

| Étape | Précision | Preuve |
|---|---|---|
| 6.1 Installation | Mesurer mémoire et stabilité avant de poursuivre | Splunk Web accessible, consommation relevée |
| 6.2 Configuration | Application `mcp_sentinel` versionnée, TLS de laboratoire | Index alimentés ; `mcp_threat_intel` le sera en Phase 7 |
| 6.3 Connecteur | Classement des codes HEC, accusés, file de rebut | Splunk arrêté puis relancé : aucun événement perdu |
| 6.4 Règles SPL | Quinze règles, logique propre à Splunk | Un test positif et un négatif par règle, exécutés **dans Splunk** |
| 6.5 Alertes | Suppression des répétitions, liste d'URL autorisées | Une attaque produit une alerte, pas dix |
| 6.6 Tableaux de bord | Quatre, sur données indexées | Captures avec les recherches associées |
| 6.7 Validation | Dix scénarios de bout en bout | Attaque, événement, règle, alerte : preuves conservées |

Démarches à votre charge au début de la phase : compte Splunk, acceptation du contrat, demande de licence Developer.

### Phases 7 à 9

- **Point de décision avant la Phase 8** : mémoire (R-01).
- Phase 7 : ATLAS intégré depuis le YAML officiel, directement dans Splunk ; chaque contexte conserve source, date et péremption.
- Phase 8 : TheHive 6, Cassandra 4.1, Elasticsearch 8.19 ; compatibilité de `thehive4py` à vérifier, sinon API directe.
- Phase 9 : toute action modifiant un système passe par une approbation humaine.

**Preuves :** alerte enrichie ; alerte Splunk devenue incident TheHive sans doublon ; workflow arrêté tant que l'approbation manque.

### Phase 10 – Interface

- Neuf pages alimentées par le backend ; aucune donnée fictive non signalée.
- Une page dont le service n'est pas déployé affiche son état réel, jamais une maquette.

**Preuve :** aucun secret dans le navigateur ; chaque chiffre affiché est retrouvé par une recherche Splunk.

### Phases 11 et 12

- Rapport de validation avec mesures brutes ; analyse des secrets sur tout l'historique Git avant publication.

## 3. Points d'arrêt

| Moment | Question | Si la réponse est non |
|---|---|---|
| Fin de Phase 1 | WSL et Docker sont-ils stables ? | Ne pas commencer le laboratoire |
| Étape 6.1 | Splunk est-il stable sous 3,5 Go ? | Traiter la mémoire avant les règles SPL |
| Avant Phase 8 | La mémoire est-elle disponible ? | Passer à la Phase 10 sur le périmètre Splunk, phases 8 et 9 `BLOCKED` |
| Avant Phase 12 | L'historique Git est-il sans secret ? | Ne pas publier |

## 4. Première version démontrable

À la fin de la Phase 6, le projet couvre déjà la chaîne prioritaire : agent, passerelle, détection, politique, Splunk, règle SPL, alerte.
