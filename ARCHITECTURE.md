# MCP Sentinel – Architecture

> Statut : **proposition de Phase 0, en attente de validation.** Aucun composant décrit ici n'est encore développé ni installé.
> Date : 2026-12-22. Versions et sources : [TECH_STACK.md](TECH_STACK.md). Menaces et contrôles : [SECURITY_DESIGN.md](SECURITY_DESIGN.md).

## 1. Principes

1. **Point de passage obligatoire.** Les serveurs MCP protégés n'ont aucun port publié et vivent sur un réseau Docker interne où seule la passerelle est présente. Le contournement est empêché par le réseau, pas par une convention.
2. **Refus par défaut.** Politique absente, invalide, indisponible ou indéfinie ; détecteur en erreur ; audit impossible à écrire : l'appel est refusé.
3. **La décision est locale, l'analyse est dans Splunk.** La passerelle bloque en temps réel sans dépendre de Splunk. Splunk corrèle, alerte et sert à l'investigation.
4. **Rien d'exécuté sans trace.** L'événement est écrit durablement avant l'exécution de l'outil.
5. **L'agent est non fiable.** Tout ce qu'il fournit (identifiants de session, contexte, justification) est un indice, jamais une preuve.

## 2. Vue d'ensemble

```mermaid
flowchart TB
  subgraph WIN["Windows 11 (hôte)"]
    BR["Navigateur de l'analyste"]
  end
  subgraph WSL["WSL2 Ubuntu 24.04 – Docker Engine"]
    LLM["Ollama (GPU)<br/>réseau interne"]
    AG["Agent IA de laboratoire<br/>PydanticAI + client MCP"]
    SIM["Simulateurs déterministes<br/>(10 scénarios)"]
    AG --> LLM
    GW["MCP Sentinel Gateway<br/>+ Security Engine (en processus)"]
    OPA["Open Policy Agent"]
    LAB["Serveur(s) MCP de laboratoire<br/>réseau interne, aucun port publié"]
    PG[("PostgreSQL<br/>état + outbox")]
    SHIP["Expéditeur HEC"]
    API["Backend FastAPI"]
    UI["Console React"]
    SPL["Splunk Enterprise"]
    subgraph P79["Phases 7 à 9"]
      CTI["OpenCTI"]
      HIVE["TheHive + Cortex"]
      SHUF["Shuffle"]
    end
  end
  AG -->|"Streamable HTTP + jeton"| GW
  SIM --> GW
  GW <-->|décision| OPA
  GW -->|appels autorisés| LAB
  GW -->|outbox| PG
  PG --> SHIP -->|HEC HTTPS| SPL
  SPL -->|webhook d'alerte| API
  API -->|"REST 8089 : relecture du sid"| SPL
  API <--> PG
  API <--> CTI
  API <--> HIVE
  SHUF <--> API
  BR --> UI --> API
```

Correspondance avec les huit couches du cahier des charges : 1 = agent, Ollama, simulateurs ; 2 = Gateway ; 3 = Security Engine ; 4 = OPA ; 5 = Splunk ; 6 = OpenCTI ; 7 = TheHive, Cortex, Shuffle ; 8 = React et FastAPI.

## 3. Traitement d'un appel d'outil

| # | Étape | En cas d'échec |
|---|---|---|
| 1 | Contrôle `Origin` et `Host`, taille de requête, cohérence en-têtes/corps | 403, ou 400 `HeaderMismatch` (-32020) |
| 2 | Authentification de l'agent (jeton propre à la passerelle, audience vérifiée) | 401 |
| 3 | Attribution de `session_id`, `correlation_id`, `event_id` | refus |
| 4 | Outil présent au catalogue approuvé, empreinte de sa définition inchangée | refus (indice de *tool poisoning*) |
| 5 | Validation des arguments contre le schéma JSON **épinglé** | refus |
| 6 | Détection sur la requête, calcul du score de risque | refus si un détecteur échoue |
| 7 | Décision OPA (identité, outil, ressource, sensibilité, score) | refus |
| 8 | Écriture durable de l'événement de décision | refus |
| 9 | Exécution par le serveur MCP, avec délai maximal | erreur journalisée |
| 10 | Inspection de la réponse : secrets, données personnelles, injection indirecte | réponse masquée ou bloquée |
| 11 | Écriture de l'événement de résultat, réponse à l'agent | – |

La décision finale est **la plus restrictive** entre le moteur de détection et OPA. Un score faible ne peut jamais transformer un DENY en ALLOW.

### REQUIRE_APPROVAL

L'appel n'est pas maintenu en attente. La passerelle répond par une erreur lisible contenant un `approval_id`. Un analyste approuve dans la console, **jamais l'agent**. L'agent rejoue ensuite l'appel ; l'approbation est à usage unique, expire, et reste liée à l'agent, à l'outil et à l'empreinte exacte des arguments.

## 4. Décisions d'architecture

| ID | Décision | Raison |
|---|---|---|
| ADR-01 | WSL2 Ubuntu 24.04 + Docker Engine, sans Docker Desktop | Splunk Enterprise n'est pas supporté sous Windows 11 mais l'est sous Ubuntu 24.04 ; une couche de moins ; l'édition Famille n'est pas citée dans les prérequis WSL 2 de Docker Desktop |
| ADR-02 | Splunk dans l'image officielle, volumes nommés pour `/opt/splunk/etc` et `/opt/splunk/var` | Méthode documentée ; un montage depuis `C:` exposerait à des erreurs de verrouillage de fichiers |
| ADR-03 | SDK MCP v2, serveur **bas niveau** (`mcp.server.Server`), contrôles dans `on_call_tool` | Liste d'outils dynamique ; le mécanisme *middleware* est annoncé « provisional », donc inadapté à un contrôle de sécurité |
| ADR-04 | Validation des arguments faite par la passerelle | Le serveur bas niveau du SDK **ne valide pas** les arguments |
| ADR-05 | `session_id` attribué par la passerelle | La spécification MCP 2026-07-28 a supprimé les sessions de protocole et `Mcp-Session-Id` |
| ADR-06 | Security Engine = bibliothèque Python chargée par la passerelle ; OPA = service séparé | Un saut réseau de moins sur le chemin critique ; les politiques restent indépendantes du code |
| ADR-07 | Boîte d'envoi transactionnelle dans PostgreSQL, accusés de réception HEC | Pas de perte si Splunk est arrêté ; pas de second système de file |
| ADR-08 | `httpx2` à la place de `httpx` | Le SDK MCP v2 et PydanticAI dépendent déjà de `httpx2` ; éviter deux clients HTTP |
| ADR-09 | Semgrep et `pycti` hors de l'environnement principal | Conflits de dépendances démontrés ([TECH_STACK §4](TECH_STACK.md#4-compatibilité-vérifiée)) |
| ADR-10 | API REST Splunk appelée directement, sans `splunk-sdk` | `splunk-sdk` 3.0.2 exige Python ≥ 3.13 |
| ADR-11 | Webhook Splunk traité comme un simple signal | La documentation ne décrit aucune signature ; le backend relit l'alerte par son `sid` via l'API REST |
| ADR-12 | Tests fondés sur des simulateurs déterministes, l'agent LLM servant à la démonstration | Un modèle de langage n'est pas reproductible |
| ADR-13 | Dépôt dans `C:\dev\mcp-sentinel` | `Documents` est synchronisé par OneDrive et le profil utilisateur est déjà un dépôt Git relié à GitHub |
| ADR-14 | Mots de passe dans `~/.config/mcp-sentinel/secrets` (Ubuntu), montés comme secrets Docker | Hors du dépôt, absents de l'environnement des conteneurs et de `docker inspect` |
| ADR-15 | Rôle PostgreSQL `sentinel` sans privilège d'administration | Une faille du backend ne donne pas le contrôle du serveur de base de données |
| ADR-16 | Aucune version publiée depuis moins de 7 jours | Réduit le risque d'adopter un paquet piégé (R-15) |
| ADR-17 | Ollama et l'agent IA dans Docker, sur réseaux internes, et non sous Windows | Sous Windows, l'agent n'aurait pu joindre le serveur vulnérable qu'en publiant son port ; le modèle n'a ainsi aucun accès à Internet |
| ADR-18 | Fausses clés du laboratoire calculées à l'exécution | Détectables comme de vraies clés, sans jamais figurer dans le dépôt |

## 5. Sessions et corrélation

| Champ | Origine | Usage |
|---|---|---|
| `agent_id` | Jeton authentifié | Identité fiable, clé principale de corrélation |
| `session_id` | Passerelle : identifiant aléatoire lié à l'agent ; à défaut, session implicite fermée après inactivité | Regroupe les appels d'une même activité |
| `correlation_id` | `traceparent` s'il est valide, sinon généré | Relie tous les événements d'un même appel |
| `event_id` | UUID généré à l'écriture | Dédoublonnage dans Splunk |

Un agent qui omet ou falsifie son identifiant de session reste corrélé par `agent_id`.

## 6. Événements et ingestion Splunk

Le schéma du cahier des charges (§11) est conservé et complété par : `schema_version`, `user_id`, `mcp_server`, `resource`, `resource_sensitivity`, `tool_definition_hash`, `decision_source`, `policy_id`, `detections[]`, `atlas_techniques[]`, `args_hash`, `latency_ms`, `environment`. Les arguments bruts ne sont jamais envoyés : empreinte et aperçu masqué uniquement.

| Index | Sourcetypes | Contenu |
|---|---|---|
| `mcp_gateway` | `mcp:gateway`, `mcp:agent` | Appels, résultats, authentification, activité des agents |
| `mcp_detection` | `mcp:security` | Résultat unitaire de chaque détecteur |
| `mcp_security` | `mcp:security` | Événement consolidé avec la décision finale |
| `mcp_audit` | `mcp:policy` | Décisions OPA, approbations, modifications de politiques |
| `mcp_threat_intel` | `mcp:threat` | Enrichissements, source, date, expiration |
| `mcp_incidents` | `mcp:incident` | Cycle de vie des incidents |

**Garantie de livraison : au moins une fois.** Une ligne ne quitte l'outbox qu'après l'accusé HEC. Un doublon reste possible après une coupure ; les recherches dédoublonnent sur `event_id`.

| Réponse HEC | Classement | Action |
|---|---|---|
| Réseau, délai dépassé, HTTP 500, 503 (codes 8, 9, 18, 19, 20, 23), HTTP 429 (26, 27) | Temporaire | Réessai, attente exponentielle avec gigue, plafonnée |
| HTTP 200 avec codes 24, 25 | Avertissement | Ralentir l'envoi |
| HTTP 401/403 (1, 2, 3, 4), codes 21, 22 | Configuration | Suspendre l'envoi, **conserver** les événements, alerter |
| HTTP 400 (5, 6, 7, 10 à 16) | Permanent | File de rebut consultable, jamais de suppression silencieuse |

Ce classement est notre interprétation : Splunk publie les codes sans dire lesquels réessayer.

## 7. Réseaux

| Réseau Docker | Type | Membres |
|---|---|---|
| `edge` | publié sur `127.0.0.1` | console, backend, passerelle, Splunk |
| `lab_agents` | interne | simulateurs, passerelle |
| `mcp_backend` | interne | passerelle, serveurs MCP de laboratoire. **En Phase 2, simulateur et agent y sont aussi** ; ils passent sur `lab_agents` en Phase 3 |
| `llm` | interne | agent, Ollama |
| `download` | sortie Internet | téléchargement ponctuel du modèle, aucun autre service |
| `control` | interne | passerelle, backend, OPA |
| `data` | interne | passerelle, backend, expéditeur, PostgreSQL |
| `siem` | interne | expéditeur, backend, Splunk |

## 8. Ports

Tous les ports publiés sont liés à `127.0.0.1`. Au 2026-12-22, aucun n'est occupé ni réservé par Windows sur la machine cible.

| Port hôte | Service | Phase | Publié |
|---|---|---|---|
| 5173 | Console React (développement) | 10 | oui |
| 8443 | Console React (production, HTTPS) | 10 | oui |
| 8100 | Gateway, chemin `/mcp` | 3 | oui |
| 8200 | API backend | 3 | oui |
| 8000 | Splunk Web | 6 | oui |
| 8088 | Splunk HEC (HTTPS) | 6 | oui |
| 8089 | Splunk REST | 6 | oui |
| 11434 | Ollama | 2 | non |
| 9100 | Serveur MCP de laboratoire | 2 | **jamais** |
| 8181 | OPA | 5 | non |
| 5432 | PostgreSQL | 1 | non |
| 8180 | OpenCTI | 7 | oui |
| 9000 | TheHive | 8 | oui |
| 9001 | Cortex | 8 | oui |
| 3001, 3443, 5001 | Shuffle | 9 | oui |

Conflits évités : OpenCTI passe sur 8180 ; le stockage objet d'OpenCTI (9000) et les Elasticsearch/OpenSearch (9200) d'OpenCTI, TheHive et Shuffle restent internes.

## 9. Mémoire

Machine : 15,8 Go de RAM, 4 cœurs / 8 threads. Les plafonds du socle sont des **cibles à mesurer**, pas des mesures.

| Profil Compose | Contenu | Mémoire |
|---|---|---|
| `core` | Splunk 3,5 ; passerelle et moteur 2 ; backend 0,5 ; PostgreSQL 0,5 ; laboratoire 0,25 ; OPA 0,125 ; expéditeur 0,125 ; console 0,06 ; système 0,7 | **≈ 7,8 Go** (plafond WSL : 8 Go) |
| `cti` | OpenCTI, somme des minimums officiels par composant | **≈ 18 Go** (hôte officiel : 32 Go minimum) |
| `ir` | TheHive + Cortex, profil officiel de test | **8 Go, 4 vCPU** |
| `soar` | Shuffle | **4 Go minimum**, 8 Go conseillés |

Conséquences :

- **Phases 1 à 6 : réalisables sur cette machine**, en fermant Chrome pendant l'usage de Splunk (Chrome occupe 5,7 Go et il reste 2 Go libres au moment de l'audit).
- **Phases 7 à 9 : non réalisables en chaîne complète avec 16 Go.** Options dans [RISKS.md](RISKS.md#r-01--mémoire-insuffisante-pour-les-phases-7-à-9).

## 10. Stockage

Disque `C:` : 120,7 Go libres sur 455,9 (SSD NVMe). Hors chiffres officiels signalés, ce sont des estimations.

| Poste | Prévision |
|---|---|
| Ubuntu, Docker, images du socle | 15 Go |
| Index Splunk, plafonnés par `maxTotalDataSizeMB` | 5 Go |
| PostgreSQL et outbox | 2 Go |
| Ollama : image et modèle (3,5 Go compressés + 2,1 Go) | 8 Go |
| **Sous-total phases 1 à 6** | **30 Go** |
| OpenCTI (officiel) | 50 Go |
| TheHive, Cortex, Shuffle | 20 Go |
| **Total** | **100 Go** |

Le total laisserait environ 20 Go libres : suffisant mais étroit. Les données vivent dans des volumes nommés (ext4), jamais sur `/mnt/c`.

## 11. Ajustements proposés à l'arborescence

| Cible du cahier des charges | Proposition | Raison |
|---|---|---|
| `splunk/{indexes,sourcetypes,saved_searches,alerts,dashboards}` et `splunk/app/default` | Une seule application `splunk/apps/mcp_sentinel/` | Splunk lit `default/*.conf` ; dupliquer créerait des divergences |
| `splunk/app/local/` | Exclu de Git | Contient les secrets et la configuration locale |
| `frontend/{components,pages,services}` | Sous `frontend/src/` | Convention Vite et TypeScript |
| – | `tools/requirements/` | Environnements isolés de Semgrep et de l'agent de laboratoire |
| `laboratory/normal_scenarios/` | Ajouté à côté de `attack_scenarios/` | Les témoins négatifs des règles de détection |
| `infrastructure/compose/` | Un seul `docker-compose.yml` à la racine, avec profils | Un fichier par profil dupliquerait les réseaux et les secrets |
| `frontend/dashboard/` | Regroupé avec `frontend/src/pages/` | Le tableau de bord est une page |
| – | `infrastructure/postgres/` | Création du rôle applicatif |

Un fichier `.gitkeep` marque les dossiers dont la phase n'a pas commencé.
