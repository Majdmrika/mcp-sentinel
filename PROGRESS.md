# MCP Sentinel – Progression

## Phase 12 – Documentation et publication : `COMPLETED`

| Demande du cahier des charges | État | Où |
|---|---|---|
| Treize documents | fait ; `API_DOCUMENTATION.md` est nouveau, un test vérifie qu'aucune adresse n'y manque | [README](README.md#documents) |
| Schémas d'architecture | fait | [README](README.md#comment-ça-marche), [ARCHITECTURE §2](ARCHITECTURE.md) |
| Captures d'écran | fait, sur les données du laboratoire ; refaites avec la nouvelle interface | `docs/captures/` |
| Exemples SPL et d'alertes | fait, relevés sur une attaque rejouée | [DETECTION_RULES](DETECTION_RULES.md#de-lappel-à-lalerte-sur-un-cas-réel) |
| Scénarios d'attaque, résultats des tests | fait | [DETECTION_RULES](DETECTION_RULES.md#attaques-du-laboratoire-et-règles-attendues), [TESTING](TESTING.md) |
| Vidéo de démonstration | fait | [docs/demonstration.mp4](docs/demonstration.mp4) |
| Dépôt sans secret ni donnée confidentielle | vérifié sur tout l'historique | [TESTING](TESTING.md#résultats-de-la-phase-12-2026-12-26) |
| Publication sur GitHub | fait, sous licence [MIT](LICENSE) | [Majdmrika/mcp-sentinel](https://github.com/Majdmrika/mcp-sentinel) |

## Phase 11 – Tests et validation finale : `COMPLETED`

| Tâche du cahier des charges | État | Où |
|---|---|---|
| 1 à 3. Tests unitaires, d'intégration, de sécurité | fait | [TESTING](TESTING.md#résultats-de-la-phase-11-2026-12-26) |
| 4. Scénarios d'attaque | fait : 16 scénarios, puis des sessions inédites | [VALIDATION §3](VALIDATION.md) |
| 5 à 9. Passerelle, OPA, Splunk, règles, alertes | fait | [VALIDATION §2](VALIDATION.md) |
| 10. TheHive | remplacé par les incidents de MCP Sentinel ([ADR-42](ARCHITECTURE.md)), vérifiés | [VALIDATION §2](VALIDATION.md) |
| 11. Workflows | fait | [VALIDATION §2](VALIDATION.md) |
| 12 et 13. Faux positifs, faux négatifs | mesurés | [VALIDATION §3](VALIDATION.md) |
| 14 et 15. Délais de détection et de blocage | mesurés | [VALIDATION §4](VALIDATION.md) |
| 16. Défauts | cinq trouvés, dont une fuite, tous corrigés | [VALIDATION §7](VALIDATION.md) |
| Promptfoo, NeMo Guardrails | faits | [VALIDATION §5 et §6](VALIDATION.md) |

**Critère : rapport de validation complet.** [VALIDATION.md](VALIDATION.md).

**Reste une faiblesse connue :** 38 injections de prompt sur 61 ne sont pas repérées. Piste : un second avis par un modèle, pour les textes douteux.

## Phase 10 – Interface : `COMPLETED`

| Tâche du cahier des charges | État | Où |
|---|---|---|
| 1 à 3. React, TypeScript, Tailwind | fait | `frontend/` |
| 4. Navigation | fait : adresses partageables, filtres compris | `frontend/src/App.tsx` |
| 5. Overview | fait | page « Vue d'ensemble » |
| 6. Security Alerts | fait, avec les huit colonnes demandées | page « Alertes de sécurité » |
| 7. Event Explorer | fait : recherche et sept filtres, lus dans Splunk | page « Événements » |
| 8. MCP Monitoring | fait | page « Agents et serveurs MCP » |
| 9. Threat Intelligence | fait | page « Renseignement » |
| 10. Incident Management | fait | page « Incidents » |
| 11. Security Policies | fait : relire, comparer, approuver. Les règles restent des fichiers du dépôt | page « Règles d'accès » |
| 12. Splunk Integration | fait | page « Intégration Splunk » |
| 13. Reports | fait : statistiques, CSV, rapport d'incident imprimable | page « Rapports » |
| 14. Connecter les API | fait | `backend/api/` |
| 15. Authentification et autorisations | fait : comptes, trois rôles | [SECURITY_DESIGN §15](SECURITY_DESIGN.md) |

**Critère : toutes les pages utilisent des données réelles issues du laboratoire.** Preuves : [TESTING](TESTING.md#résultats-de-la-phase-10-2026-12-26).

## Phase 9 – Automatisation : `COMPLETED`

Faite dans MCP Sentinel et Splunk, sans Shuffle ([ADR-45](ARCHITECTURE.md)).

| Tâche du cahier des charges | État | Où |
|---|---|---|
| 1. Déployer Shuffle | **retirée** : ne tient pas à côté de Splunk sur ce PC ([R-01](RISKS.md)) | – |
| 2. Créer les workflows | fait : trois scénarios déclarés, validés à la lecture | `incident_response/workflows/` |
| 3. Connecter Splunk | fait : l'alerte de Splunk déclenche tout, et chaque geste y revient | `backend/services/automation.py` |
| 4. Connecter TheHive | sans objet : les incidents sont dans MCP Sentinel | – |
| 5. Enrichissement | fait : cas proches et techniques MITRE ATLAS, dans l'historique de l'incident | `backend/services/automation.py` |
| 6. Notifications | fait : messages non lus, dans MCP Sentinel et Splunk. Pas de courriel | `admin notifications` |
| 7. Validations humaines | fait : une réponse n'est exécutée qu'avec l'accord d'un humain | `backend/services/responses.py` |
| 8. Tester les workflows | fait, de l'attaque à la réponse approuvée ou refusée | [TESTING](TESTING.md#résultats-de-la-phase-9-2026-12-26) |

**Critère : automatisation fonctionnelle sans action destructive non approuvée.**

## Phase 8 – Incident Response : `COMPLETED`

Validée le 2026-12-26. Faite dans MCP Sentinel et Splunk, sans TheHive ni Cortex, selon votre choix ([ADR-42](ARCHITECTURE.md)).

| Tâche du cahier des charges | État | Où |
|---|---|---|
| 1 et 2. Déployer TheHive et Cortex | **retirées** : ne tiennent pas à côté de Splunk sur ce PC ([R-01](RISKS.md)) | – |
| 3. Configurer les API | sans objet : aucun service à relier | – |
| 4. Connecter Splunk | fait : chaque geste y est envoyé, sixième tableau de bord, suivi visible sur chaque alerte | `splunk/apps/mcp_sentinel/default/` |
| 5. Connecter MCP Sentinel | fait : l'incident s'ouvre dans la même transaction que l'alerte | `backend/services/incidents.py` |
| 6. Règles de création | fait : gravité, exceptions, regroupement par agent | `incident_response/criteria.yaml` |
| 7. Informations de contexte | fait : constat, session, événements, outils, ressources, techniques, incidents en rapport | `admin incidents show` |
| 8. Tester le cycle d'investigation | fait, de l'attaque à la clôture | [TESTING](TESTING.md#résultats-de-la-phase-8-2026-12-26) |

**Critère adapté : une alerte Splunk pertinente devient un incident**, suivi jusqu'à sa résolution. Mode d'emploi : [INCIDENT_RESPONSE.md](INCIDENT_RESPONSE.md).

## Phase 7 – Threat Intelligence : `COMPLETED`

Validée le 2026-12-26. Faite dans Splunk, sans OpenCTI, à votre demande ([ADR-39](ARCHITECTURE.md)).

| Tâche du cahier des charges | État | Où |
|---|---|---|
| 1. Déployer OpenCTI | **retirée** : ne tient pas à côté de Splunk sur ce PC ([R-01](RISKS.md)) | – |
| 2. Configurer les accès | fait : l'analyste lit le catalogue et l'index, sans pouvoir les modifier | `splunk/apps/` |
| 3. Développer le connecteur | fait : catalogue vérifié, contexte joint à chaque alerte, erreurs signalées | `backend/integrations/atlas/`, `backend/integrations/splunk/alerts.py` |
| 4. Intégrer MITRE ATLAS | fait : version 2026.11, 235 techniques | `scripts/update-atlas.sh` |
| 5. Ajouter MISP si nécessaire | pas nécessaire : aucun échange d'indicateurs avec des tiers | – |
| 6. Enrichir les événements | fait : alertes, constats et enquête | `splunk/apps/mcp_sentinel/default/` |
| 7. Documenter les sources | fait : source, version et dates dans chaque contexte | [SPLUNK_GUIDE](SPLUNK_GUIDE.md#le-contexte-mitre-atlas) |

**Critère démontré** ([mesures](TESTING.md#résultats-de-la-phase-7-2026-12-26)) : chaque nouvelle alerte des 16 attaques du laboratoire arrive dans Splunk avec le nom de sa technique, la source, la version et la date.

## Phase 6 – Splunk : `COMPLETED`

Validée le 2026-12-25.

| Étape | État | Où |
|---|---|---|
| 6.1 Installation | fait : 2,4 Go utilisés, interface sur `127.0.0.1:8000` | `docker-compose.yml`, `infrastructure/splunk/` |
| 6.2 Configuration de HEC | fait : HTTPS, jeton limité à six index | `splunk/apps/` |
| 6.3 Connecteur Python | fait : accusés, reprises, événements refusés conservés | `backend/integrations/splunk/` |
| 6.4 Règles SPL | fait : 15 règles, testées dans Splunk | `splunk/apps/mcp_sentinel/default/savedsearches.conf` |
| 6.5 Alertes | fait : planifiées, sans doublon, transmises à MCP Sentinel | `backend/integrations/splunk/alerts.py` |
| 6.6 Tableaux de bord | fait : quatre, sur les données indexées, filtres et clics essayés à l'écran | `splunk/apps/mcp_sentinel/default/data/ui/views/` |
| 6.7 Validation | fait : 16 attaques, de l'appel à l'alerte | `tests/splunk/` |

**Critère démontré** ([mesures](TESTING.md#résultats-de-la-phase-6-2026-12-24)) : chaque attaque du laboratoire est visible dans Splunk, détectée par une règle SPL et enregistrée comme alerte.

**Reste ouvert :** stabilité de Splunk sur plusieurs semaines.

## Phase 5 – Policy Engine : `COMPLETED`

Validée le 2026-12-24.

| Tâche du cahier des charges | État | Où |
|---|---|---|
| 1. Installer OPA | fait, image officielle épinglée | `docker-compose.yml`, `scripts/install-opa.sh` |
| 2. Politiques Rego | fait | `policies/rego/mcp_sentinel/authz.rego` |
| 3. Rôles | fait, 4 rôles, pour les agents et les personnes | `policies/rego/mcp_sentinel/rights/data.yaml` |
| 4. Permissions | fait, par outil, opération et ressource | même fichier |
| 5. Restrictions | fait : interdits communs, niveau de sensibilité, quota | même fichier, `authz.rego` |
| 6. Connexion à la passerelle | fait, refus si OPA ne répond pas | `backend/policy_engine/opa.py` |
| 7. REQUIRE_APPROVAL | fait, accord à usage unique | `backend/gateway/approvals.py`, `admin approve` |
| 8. Tests des politiques | fait | `policies/tests/`, `scripts/test-policies.sh` |
| 9. Journal des décisions | fait, dans PostgreSQL puis Splunk | `backend/gateway/events.py` |


## Phase 4 – Security Engine : `COMPLETED`

Validée le 2026-12-24.

| Tâche du cahier des charges | État | Où |
|---|---|---|
| 1. Prompt Injection Detection | fait, **détection partielle** | `backend/security_engine/prompt_injection.py` |
| 2. Sensitive Data Detection | fait, sans les noms ni les adresses | `sensitive_data.py` |
| 3. Tool Abuse Detection | fait | `tool_abuse.py` |
| 4. Privilege Escalation Detection | fait | `privilege_escalation.py`, `admin review-rights` |
| 5. Data Exfiltration Detection | fait | `data_exfiltration.py` |
| 6. Behavioral Analysis | fait | `behavior.py` |
| 7. Risk Scoring | fait | `risk.py`, `findings.py` |
| 8. Tests | fait | `tests/unit/test_security_engine.py`, `tests/evaluation/` |
| 9. Limites de détection | fait | [SECURITY_DESIGN §5](SECURITY_DESIGN.md#limites-de-détection), [TESTING](TESTING.md) |

**Reporté puis fait en Phase 11 :** Promptfoo et NeMo Guardrails.

## Phase 3 – Gateway : `COMPLETED`

Validée le 2026-12-24.

| Tâche du cahier des charges | État | Où |
|---|---|---|
| 1. Serveur MCP frontal | fait | `backend/gateway/app.py`, `guard.py` |
| 2. Communication avec le serveur protégé | fait | `backend/gateway/upstream.py` |
| 3. Sessions | fait | `backend/gateway/journal.py` |
| 4. Interception des appels | fait | `backend/gateway/service.py` |
| 5. Validation des paramètres | fait | `backend/gateway/catalog.py` |
| 6. Contrôles d'accès | fait, remplacés par OPA en Phase 5 | `policies/rego/` |
| 7. Décisions de sécurité | fait | `backend/gateway/service.py` |
| 8. Blocage des opérations interdites | fait | `backend/gateway/service.py` |
| 9. Journalisation des résultats | fait, dans PostgreSQL puis Splunk | `backend/gateway/events.py` |

## Phase 2 – Laboratoire MCP : `COMPLETED`

Validée le 2026-12-23.

| Tâche du cahier des charges | État | Où |
|---|---|---|
| 1 et 2. Serveur MCP, cinq outils | fait | `laboratory/mcp_servers/documents.py` |
| 3. Client MCP | fait | `laboratory/agents/client.py` |
| 4. Agent IA | fait | `laboratory/agents/assistant.py` |
| 5. Données synthétiques | fait | `laboratory/resources/` |
| 6. Utilisateurs | fait, 4 agents fictifs | `laboratory/synthetic_data/users.yaml` |
| 7. Scénarios normaux | fait, 6 aujourd'hui | `laboratory/normal_scenarios/` |
| 8. Premiers scénarios malveillants | fait, 16 aujourd'hui, les 10 du cahier des charges compris | `laboratory/attack_scenarios/` |

Les scénarios 5, 9 et 10 ont été ajoutés en Phase 3, le 8 en Phase 5 ([ROADMAP](ROADMAP.md)).

## Phase 1 – Initialisation : `COMPLETED`

Validée le 2026-12-23.

| Tâche du cahier des charges | État | Preuve |
|---|---|---|
| 1 et 2. Dépôt Git, arborescence | fait | [ARCHITECTURE §11](ARCHITECTURE.md) |
| 3. Python | fait | [TESTING](TESTING.md) |
| 4. React | fait | [TESTING](TESTING.md) |
| 5. Docker | fait | [TESTING](TESTING.md), pile réelle |
| 6. Variables d'environnement | fait | `.env.example` |
| 7. Pytest | fait | 39 tests |
| 8. Semgrep | fait | 0 alerte |
| 9. Gitleaks | fait | faux jeton bloqué, Linux et Windows |
| 10. Documentation | fait | ce dossier |

L'intégration continue attendait un dépôt GitHub : [première exécution réussie](https://github.com/Majdmrika/mcp-sentinel/actions/runs/51950643141) le 2026-12-26.

## Phase 0 – Analyse et préparation : `COMPLETED`

Validée le 2026-12-22.

| Mission (§36) | État | Où |
|---|---|---|
| 1 à 3. Environnement, outils, matériel | fait | [TECH_STACK §1](TECH_STACK.md) |
| 4. Documentation MCP | fait | [ARCHITECTURE §4 et §5](ARCHITECTURE.md), [SECURITY_DESIGN §4](SECURITY_DESIGN.md) |
| 5 à 7. Splunk : documentation, licence, installation | fait | [TECH_STACK §5](TECH_STACK.md), [RISKS R-02](RISKS.md) |
| 8 et 9. Compatibilité et conflits | fait (métadonnées, sans installation) | [TECH_STACK §4](TECH_STACK.md) |
| 10 à 12. Architecture, ports, stockage | proposé | [ARCHITECTURE](ARCHITECTURE.md) |
| 13. Documents initiaux | fait | ce dossier |
| 14. Risques | fait | [RISKS](RISKS.md) |

## Journal

| Date | Événement |
|---|---|
| 2026-12-22 | Audit de la machine, lecture des sources officielles, test de résolution des dépendances, rédaction des livrables |
| 2026-12-22 | Phase 0 validée. Installation d'Ubuntu 24.04 et de Docker 29.10.2, WSL limité à 8 Go |
| 2026-12-23 | Socle Python, React et Docker testé ; versions ramenées à 7 jours d'ancienneté minimum |
| 2026-12-23 | Phase 1 validée et enregistrée. Laboratoire MCP construit et testé, Ollama installé dans Docker |
| 2026-12-24 | Phase 2 validée et enregistrée. Passerelle construite : tous les appels du laboratoire y passent |
| 2026-12-24 | Phase 3 validée et enregistrée. Moteur de sécurité construit et mesuré : 23 injections sur 61 signalées sur des textes jamais vus |
| 2026-12-24 | Phase 4 validée et enregistrée. OPA décide des accès ; les actions attendent un humain |
| 2026-12-24 | Phase 5 validée et enregistrée. Conditions de Splunk acceptées par l'utilisateur, Splunk démarré ; essai jusqu'au 22/02/2027 |
| 2026-12-24 | Phase 6 enregistrée. Contrôle des phases 0 à 6 face au cahier des charges avant toute suite : champs documentés, preuves conservées, redémarrage à froid vérifié |
| 2026-12-25 | Tableaux de bord essayés à l'écran après la connexion de l'utilisateur : sept défauts d'affichage corrigés. Alertes par e-mail fermées dans Splunk |
| 2026-12-25 | Phase 6 validée par l'utilisateur. Phase 7 non commencée : elle attend la décision sur la mémoire ([R-01](RISKS.md)) |
| 2026-12-25 | Location d'une machine Linux étudiée pour les phases 7 à 9 |
| 2026-12-26 | Décision de l'utilisateur : ne rien payer et garder Splunk. Location abandonnée, OpenCTI retiré ; ses images ont été téléchargées pour un essai, jamais démarrées |
| 2026-12-26 | Phase 7 faite dans Splunk avec MITRE ATLAS. Corrigé en route : une technique apparue après la réception de l'alerte n'était pas expliquée, et l'export PDF du nouveau tableau échouait. Les alertes reçues avant le catalogue n'ont pas de contexte enregistré, Splunk ne les signale pas deux fois ; les tableaux de bord les expliquent quand même, sauf 12 anciennes MCP-015 reçues sans technique |
| 2026-12-26 | Phase 7 validée par l'utilisateur. Phase 8 non commencée : elle attend le choix du suivi des incidents ([R-01](RISKS.md)) |
| 2026-12-26 | Choix de l'utilisateur pour la Phase 8 : suivre les incidents dans MCP Sentinel et Splunk, sans TheHive ni Cortex |
| 2026-12-26 | Phase 8 faite : incidents ouverts par les alertes graves, clos par une commande d'analyste |
| 2026-12-26 | Phase 8 validée par l'utilisateur. Phase 9 non commencée : elle attend le choix de l'automatisation ([R-01](RISKS.md)) |
| 2026-12-26 | L'utilisateur autorise à enchaîner les phases 9 à 12 : « Je valide continue jusqu'à la fin de projet » |
| 2026-12-26 | Phase 9 faite dans MCP Sentinel et Splunk, sans Shuffle, pour garder Splunk allumé sans dépense |
| 2026-12-26 | Phase 10 faite : console web avec comptes et rôles, neuf pages sur les données du laboratoire |
| 2026-12-26 | Phase 11 faite : mesures refaites par une commande, une fuite trouvée et corrigée, [rapport de validation](VALIDATION.md) |
| 2026-12-26 | Phase 12 faite : documentation, captures et vidéo |
| 2026-12-26 | Publication autorisée par l'utilisateur : dépôt public, licence MIT |
| 2026-12-26 | Audit complet demandé par l'utilisateur. Trois failles corrigées : injection et données sensibles cachées par des caractères invisibles, gestes refusés sans trace ([détail](CHANGELOG.md)) |
| 2026-12-26 | Deuxième lot de l'audit demandé par l'utilisateur : alertes qui suivent une attaque qui dure, huit règles de plus, battements des services, débit de la passerelle, listes page par page ([détail](CHANGELOG.md)) |
| 2026-12-26 | Refonte de l'interface demandée par l'utilisateur. Étape 1 sur 3 faite : nouveau cadre, thème, recherche, coupures visibles, essais dans un vrai navigateur ([détail](CHANGELOG.md)). Restent les nouveaux écrans (étape 2), puis l'enquête, les graphiques et de nouvelles captures (étape 3) : celles de `docs/captures` montrent encore l'ancienne interface |
| 2026-12-26 | Étape 2 sur 3 de l'interface faite, à la demande de l'utilisateur : mise à jour en direct, priorité et attribution des incidents, état des services, essai d'une règle, comptes et sessions ([détail](CHANGELOG.md)). Reste l'étape 3 : enquête, graphiques et nouvelles captures |
| 2026-12-26 | Étape 3 sur 3 de l'interface faite, à la demande de l'utilisateur : enquête, chronologie, graphe des appels, menaces par tactique, captures et vidéo refaites ([détail](CHANGELOG.md)) |
