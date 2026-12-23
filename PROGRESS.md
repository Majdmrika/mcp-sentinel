# MCP Sentinel – Progression

## Phase 3 – Gateway : `COMPLETED`

Validée le 2026-12-24.

| Tâche du cahier des charges | État | Où |
|---|---|---|
| 1. Serveur MCP frontal | fait | `backend/gateway/app.py`, `guard.py` |
| 2. Communication avec le serveur protégé | fait | `backend/gateway/upstream.py` |
| 3. Sessions | fait | `backend/gateway/journal.py` |
| 4. Interception des appels | fait | `backend/gateway/service.py` |
| 5. Validation des paramètres | fait | `backend/gateway/catalog.py` |
| 6. Contrôles d'accès | fait, provisoires jusqu'à OPA | `policies/gateway/access.yaml` |
| 7. Décisions de sécurité | fait | `backend/gateway/policy.py` |
| 8. Blocage des opérations interdites | fait | `backend/gateway/service.py` |
| 9. Journalisation des résultats | fait, dans PostgreSQL | `backend/gateway/events.py` |

**Reste ouvert :** inspection des réponses (Phase 4), approbation humaine (Phase 5), envoi à Splunk (Phase 6). Limites : [SECURITY_DESIGN §10](SECURITY_DESIGN.md).

## Phase 2 – Laboratoire MCP : `COMPLETED`

Validée le 2026-12-23.

| Tâche du cahier des charges | État | Où |
|---|---|---|
| 1 et 2. Serveur MCP, cinq outils | fait | `laboratory/mcp_servers/documents.py` |
| 3. Client MCP | fait | `laboratory/agents/client.py` |
| 4. Agent IA | fait | `laboratory/agents/assistant.py` |
| 5. Données synthétiques | fait | `laboratory/resources/` |
| 6. Utilisateurs | fait, 4 agents fictifs | `laboratory/synthetic_data/users.yaml` |
| 7. Scénarios normaux | fait, 5 | `laboratory/normal_scenarios/` |
| 8. Premiers scénarios malveillants | fait, 6 sur 10 | `laboratory/attack_scenarios/` |

Les scénarios 5, 9 et 10 ont été ajoutés en Phase 3 ; le 8 attend la Phase 5 ([ROADMAP](ROADMAP.md)).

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

**Reste ouvert :** l'exécution de l'intégration continue exige un dépôt GitHub, qui n'existe pas encore.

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
