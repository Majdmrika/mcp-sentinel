# MCP Sentinel – Stack technologique

> Versions relevées le 2026-12-22 dans PyPI, npm, GitHub et Docker Hub.
> Celles de la Phase 1 sont installées et figées (`uv.lock`, `package-lock.json`, `tools/requirements/`). Les autres restent des propositions jusqu'à leur phase.
> Règle : aucune version publiée depuis moins de 7 jours. Elle a fait reculer neuf versions prévues en Phase 0.

## 1. Machine auditée

| Élément | Constat | Verdict |
|---|---|---|
| Système | Windows 11 Famille, build 26320 **Insider Preview** | Convient ; build de préversion, voir [R-10](RISKS.md) |
| Processeur | Intel i5-10300H, 4 cœurs / 8 threads | AVX, SSE4.2 et AES-NI présents (requis par Splunk) ; sous la référence de 12 cœurs |
| Mémoire | 15,8 Go (2 × 8 Go DDR4-3200), 2 Go libres à l'audit | **Contrainte principale** |
| Disque | 120,7 Go libres, SSD | Suffisant, étroit pour les phases 7 à 9 |
| GPU | GTX 1650, 4 Go, pilote 610.91, *compute capability* 7.5 | Compatible Ollama ; petits modèles seulement |
| WSL | 2.4.13, **aucune distribution installée** | Ubuntu 24.04 à installer |

| Outil | État |
|---|---|
| Python 3.12.3, Node 24.22.0, npm 12.2.3, pnpm, Git 2.51.0, VS Code, Java | présents |
| Docker, Ollama, OPA, Splunk, Semgrep, Gitleaks, GitHub CLI, uv | absents |

## 2. Versions recommandées

### Socle (phases 1 à 6)

| Composant | Version | Remarque |
|---|---|---|
| Ubuntu (WSL2) | 24.04 LTS | Supportée par Splunk Enterprise et Docker Engine |
| Docker Engine / Compose | 29.10.2 / 5.8.1 | Installés. Pilote `overlay2`, exigé par Splunk, imposé dans `daemon.json` et vérifié |
| uv | 0.13.15 | Installation et verrouillage des dépendances Python |
| Python | 3.12 | Le SDK MCP v2 exige 3.11 ou plus |
| `mcp` | 2.3.0 | La 2.4.0 a moins de 7 jours |
| `jsonschema`, `referencing` | 4.26.0, 0.37.0 | Validation des arguments ; déjà requis par `mcp` |
| FastAPI / Uvicorn | 0.168.1 / 0.57.0 | |
| Pydantic | 2.14.4 | |
| SQLAlchemy / Alembic / asyncpg | 2.1.10 / 1.20.1 / 0.32.0 | |
| `httpx2` | 2.18.1 | Remplace HTTPX, voir ADR-08 |
| pytest / mypy / ruff | 9.2.0 / 2.4.1 / 0.17.7 | avec `pytest-asyncio` 1.5.0 |
| Presidio | 2.2.366 | Utilisé sans modèle de langue : clés de contrôle et formats seulement (ADR-27) |
| PydanticAI (`slim`) | 2.81.0 | Agent de laboratoire |
| NeMo Guardrails | 0.25.0 | Python 3.11 à 3.13 ; agent de laboratoire |
| Open Policy Agent | 1.23.3, image `static` | Syntaxe Rego v1 (`if`, `contains`). 32 Mo de mémoire en service. Apache 2.0 |
| PostgreSQL | 18.7 | La 19.0 est disponible ; la 18 est retenue par prudence |
| Splunk Enterprise | image `splunk/splunk:10.6.2.5` | Installé, épinglé par empreinte. Repli : 10.4.6. Image compressée de 2,16 Go |
| Ollama | 0.40.22 | Conteneur Docker. La carte graphique passe par `/dev/dxg`, sans NVIDIA Container Toolkit |
| Modèle de l'agent | `granite4.1:3b` | 2,1 Go, Apache 2.0, outils et français pris en charge. Tient à 87 % sur la carte graphique |
| Semgrep / Gitleaks | 1.189.0 / 8.30.1 | Semgrep en environnement isolé ; Windows natif encore en bêta |
| Promptfoo | 0.128.0 | Compatible avec Node 24.22 |

### Interface (phase 10)

Installés : React 19.3.1, TypeScript 7.0.2, Vite 8.4.4, Tailwind CSS 4.3.5, Vitest 5.1.2, oxlint 1.98.0. Prévus : React Router 8.5.5, TanStack Query 5.108.9, Recharts 3.11.3. Tous acceptent Node 24.22.0.

`oxlint` remplace ESLint : `typescript-eslint` 8.77.0 exige TypeScript < 6.1.

### Phases 7 à 9

| Composant | Version | Dépendances à respecter |
|---|---|---|
| OpenCTI | 7.261215.0 | Elasticsearch ≥ 8, Redis ≥ 7.1, RabbitMQ ≥ 3.11, stockage S3 |
| TheHive | 6.0.0 | Cassandra 4.0 ou 4.1 (**pas 5 ni 6**), Elasticsearch 7.11 à 9.5 |
| Cortex | 4.2.0 | Elasticsearch **8.x** obligatoire |
| Elasticsearch | 8.19.26 | Seule branche commune aux trois ; instances séparées pour TheHive et Cortex, partage déconseillé par l'éditeur |
| Shuffle | 2.3.0 | OpenSearch, mémoire Java de 3 Go par défaut |
| MITRE ATLAS | 2026.11 | YAML officiel, licence Apache 2.0 |

## 3. Écarts proposés au cahier des charges

| Élément | Proposition | Raison |
|---|---|---|
| HTTPX | `httpx2` | Dépendance directe du SDK MCP v2 |
| Redis | Différé | Le document le dit « si nécessaire » ; PostgreSQL assure la file d'attente |
| Grafana | Différé, métriques techniques uniquement | Éviter le doublon avec Splunk (§4.6) |
| MISP | Non déployé au départ | Optionnel (§4.4), mémoire insuffisante |
| Client `pycti` | API GraphQL d'OpenCTI appelée directement | Conflit de dépendances |

## 4. Compatibilité vérifiée

Méthode : résolution complète des dépendances à partir des métadonnées PyPI, cible Linux x86-64 et Python 3.12, sans installation. Cela prouve que les versions coexistent, **pas** que les logiciels fonctionnent ensemble : c'est l'objet des tests de chaque phase.

| Ensemble testé | Résultat |
|---|---|
| Socle (MCP, FastAPI, SQLAlchemy…) | compatible, 37 paquets |
| Socle + Presidio | compatible, 76 paquets |
| Socle + PydanticAI | compatible, 51 paquets |
| Socle + NeMo Guardrails | compatible, 84 paquets |
| Socle + Presidio + PydanticAI + NeMo | compatible, 116 paquets |
| Socle + `thehive4py` + `pymisp` | compatible, 47 paquets |
| Socle + outils de développement | compatible, 49 paquets |
| Socle + Semgrep | **conflit** : Semgrep impose `mcp==1.29.0` |
| Socle + `pycti` | **conflit** : `opentelemetry-api~=1.35` contre `>=1.44` pour FastAPI |

Autres incompatibilités : `splunk-sdk` 3.0.2 exige Python ≥ 3.13 ; `cortex4py` n'a pas été publié depuis 2021. Les deux sont remplacés par des appels REST directs. La compatibilité de `thehive4py` 2.2.0 avec TheHive **6** n'est pas confirmée.

## 5. Licences et coûts

| Produit | Conditions | Effet sur le projet |
|---|---|---|
| **Splunk Trial** | 60 jours, 500 Mo/jour, toutes fonctions, instance unique | **En cours, jusqu'au 22/02/2027** |
| **Splunk Free** | 500 Mo/jour, sans expiration, **ni alertes ni authentification** | **Inutilisable** : le critère de la Phase 6 exige des alertes |
| **Splunk Developer** | Gratuite, 10 Go/jour, 6 mois renouvelables, toutes fonctions, développement uniquement ; inscription au programme, étude jusqu'à 3 jours | **Solution retenue** après l'essai |
| **TheHive Community** | Gratuite, 2 utilisateurs, 1 organisation, usage non commercial ; **adresse Gmail refusée**, adresse professionnelle ou universitaire exigée | Sans elle : 14 jours d'essai, puis lecture seule |
| Cortex | Libre, sans licence | – |
| OpenCTI Community | Apache 2.0 | Automatisations, SSO et journal d'audit réservés à l'édition Enterprise |
| VirusTotal public | 500 requêtes/jour, 4/minute, usage non commercial | Mise en cache obligatoire ; aucun fichier envoyé |
| Docker Engine, OPA, NeMo, PostgreSQL, Ollama, Gitleaks | Gratuits | Licence de chaque modèle Ollama à vérifier au moment du choix |

**Coût logiciel prévu : 0 €**, si les licences Splunk Developer et TheHive Community sont accordées. Coût matériel : une machine louée pour les phases 7 à 9 ([prix](RISKS.md#r-01--mémoire-insuffisante-pour-les-phases-7-à-9)).

Volume Splunk mesuré : 7,9 Mo pendant une journée d'essais intensifs, soit 1,6 % des 500 Mo quotidiens. Une alerte Splunk se déclenche à 70 %. Le plafond d'envoi prévu au départ n'a pas été ajouté : les quotas de la passerelle limitent déjà les rafales.

## 6. Points non confirmés

| Point | Vérification prévue |
|---|---|
| Stabilité de Splunk sous WSL2 sur plusieurs semaines : les pages lues n'en parlent pas. Il fonctionne ici, avec 2,4 Go | À suivre jusqu'à la fin du projet |
| Apport d'un modèle français pour Presidio (noms, adresses) : il faudrait le télécharger et mesurer ses erreurs | Non prévu ; à décider par l'utilisateur |

## 7. Sources principales

- MCP : [SDK Python](https://py.sdk.modelcontextprotocol.io/), [migration v2](https://py.sdk.modelcontextprotocol.io/migration/), [serveur bas niveau](https://py.sdk.modelcontextprotocol.io/advanced/low-level-server/), [middleware](https://py.sdk.modelcontextprotocol.io/advanced/middleware/), [changements 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/changelog), [transport](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http), [bonnes pratiques](https://modelcontextprotocol.io/specification/2026-07-28/basic/security_best_practices)
- Splunk : [Splunk Free](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.6/configure-splunk-licenses/about-splunk-free), [types de licences](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.4/configure-splunk-licenses/types-of-splunk-enterprise-licenses), [licence Developer](https://dev.splunk.com/enterprise/dev_license/), [systèmes supportés](https://help.splunk.com/en/splunk-enterprise/administer/install-and-upgrade/10.2/plan-your-splunk-enterprise-installation/system-requirements-for-use-of-splunk-enterprise-on-premises), [matériel de référence](https://help.splunk.com/en/splunk-enterprise/get-started/deployment-capacity-manual/10.9/performance-reference/reference-hardware), [image Docker](https://splunk.github.io/docker-splunk/SUPPORT.html), [codes HEC](https://help.splunk.com/en/splunk-enterprise/get-started/get-data-in/10.2/get-data-with-http-event-collector/troubleshoot-http-event-collector), [accusés HEC](https://help.splunk.com/en/splunk-enterprise/get-started/get-data-in/10.2/get-data-with-http-event-collector/about-http-event-collector-indexer-acknowledgment), [webhook](https://help.splunk.com/en/splunk-enterprise/alert-and-respond/alerting-manual/10.2/configure-alert-actions/use-a-webhook-alert-action)
- Réponse et CTI : [TheHive Community](https://strangebee.com/thehive-community-edition/), [prérequis TheHive](https://docs.strangebee.com/thehive/installation/software-requirements/), [dimensionnement OpenCTI](https://filigran.io/docs/deploy/plan/sizing/), [installation Shuffle](https://github.com/Shuffle/Shuffle/blob/main/.github/install-guide.md), [MITRE ATLAS](https://github.com/mitre-atlas/atlas-data), [OWASP MCP Top 10](https://owasp.org/www-project-mcp-top-10/)
- Outils : [OPA v1](https://www.openpolicyagent.org/docs/latest/v0-upgrade/), [Ollama GPU](https://docs.ollama.com/gpu), [NeMo Guardrails](https://github.com/NVIDIA-NeMo/Guardrails), [Presidio](https://presidio.dataprivacystack.org/installation/), [Semgrep](https://docs.semgrep.dev/prerequisites), [VirusTotal](https://docs.virustotal.com/reference/public-vs-premium-api), [configuration WSL](https://learn.microsoft.com/en-us/windows/wsl/wsl-config)
