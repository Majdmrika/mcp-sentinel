# MCP Sentinel – Architecture

> Statut : décrit ce qui est en place jusqu'à la Phase 10.
> Révisé le 2026-12-24. Versions et sources : [TECH_STACK.md](TECH_STACK.md). Menaces et contrôles : [SECURITY_DESIGN.md](SECURITY_DESIGN.md).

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
    REC["Récepteur d'alertes"]
    API["Console<br/>API FastAPI + interface React"]
    SPL["Splunk Enterprise"]
    ATL["Catalogue MITRE ATLAS<br/>fichier du dépôt"]
    AUTO["Automatisation<br/>propose, n'agit pas"]
  end
  AG -->|"Streamable HTTP + jeton"| GW
  SIM --> GW
  GW <-->|décision| OPA
  GW -->|appels autorisés| LAB
  GW -->|outbox| PG
  PG --> SHIP -->|HEC HTTPS| SPL
  SPL -->|"webhook : simple signal"| REC
  REC -->|"REST 8089 : relecture du sid"| SPL
  REC -->|alertes et incidents| PG
  API <-->|"alertes, incidents, comptes"| PG
  API -->|"REST 8089 : recherches en lecture"| SPL
  API -->|"lecture des règles"| OPA
  ATL --> REC
  ATL -->|contexte des alertes| SPL
  AUTO <-->|incidents, messages, propositions| PG
  BR -->|"8200, compte et session"| API
  BR -->|"tableaux de bord, 8000"| SPL
```

Correspondance avec les huit couches du cahier des charges : 1 = agent, Ollama, simulateurs ; 2 = Gateway ; 3 = Security Engine ; 4 = OPA ; 5 = Splunk ; 6 = catalogue MITRE ATLAS dans Splunk ; 7 = incidents et automatisation de MCP Sentinel ; 8 = React et FastAPI.

## 3. Traitement d'un appel d'outil

Du contrôle le moins coûteux au plus coûteux ; le premier refus arrête tout.

| # | Étape | En cas d'échec | Phase |
|---|---|---|---|
| 1 | `Host`, `Origin`, type de contenu, taille | 421, 403, 400, 413 | 3 |
| 2 | Jeton de l'agent : empreinte, expiration, révocation, audience | 401, motif précis dans le journal seulement | 3 |
| 3 | Cohérence des en-têtes et du corps (SDK) | 400, `HeaderMismatch` (-32020) | 3 |
| 4 | Attribution de `session_id` et `correlation_id` | refus | 3 |
| 5 | Inventaire et catalogue chargés ; OPA répond en 2 s, avec des règles qu'un humain a approuvées | refus, alerte si les règles ont changé | 3, 5 |
| 6 | Agent et utilisateur connus, quota par minute, outil au catalogue et permis aux deux | refus | 3, 5 |
| 7 | Arguments conformes au schéma **approuvé**, aucun argument inconnu, nom de ressource sûr | refus | 3 |
| 8 | Avis d'OPA sur la ressource, l'opération et la sensibilité | refus, ou approbation humaine | 5 |
| 9 | Définitions actuelles du serveur identiques au catalogue | quarantaine de l'outil et refus | 3 |
| 10 | Détection sur la requête et le passé de la session, score de risque | refus si un détecteur échoue ou dépasse 2 s | 4 |
| 11 | Accord d'un humain, si OPA ou le moteur l'exige | demande déposée, appel non exécuté | 5 |
| 12 | Écriture durable de la décision | refus | 3 |
| 13 | Exécution par le serveur MCP, 10 s au plus | erreur journalisée, sans détail pour l'agent | 3 |
| 14 | Réponse limitée au texte et à 200 000 caractères | réponse retenue | 3 |
| 15 | Inspection de la réponse : secrets et données personnelles masqués, passages suspects retirés. Résultats d'une recherche triés : seuls restent les documents que l'agent pourrait lire lui-même | réponse retenue | 4, 11 |
| 16 | Écriture durable du résultat, puis réponse à l'agent | réponse retenue | 3 |

Code : `backend/gateway/guard.py` (1 et 2), `service.py` (4 à 16), `inventory.py`, `catalog.py`, `approvals.py`, `journal.py`. OPA : `backend/policy_engine/opa.py` et `policies/rego/`. Étapes 10 et 15 : `backend/security_engine/`.

L'étape 10 a lieu même si l'accès est déjà refusé : le score d'une tentative refusée sert à l'enquête.

La décision finale est **la plus restrictive** entre le moteur de détection et OPA. Un score faible ne peut jamais transformer un DENY en ALLOW.

### Contrôle d'accès par OPA

La passerelle ramène chaque appel à six faits : agent, utilisateur, outil, opération (`list`, `search`, `read`, `execute`), sensibilité, ressource. L'agent et l'utilisateur viennent du jeton. L'opération et la sensibilité viennent de `policies/gateway/tools.yaml`. OPA applique ces règles, dans cet ordre :

1. L'agent est connu, l'utilisateur aussi, et cet agent peut agir pour lui.
2. La ressource n'est pas interdite à tous (`action/update_policy`).
3. **L'agent et l'utilisateur** ont chacun le droit sur l'outil, l'opération et la ressource.
4. La sensibilité ne dépasse le niveau d'aucun des deux.
5. Toute exécution et toute ressource critique exigent un humain.

Tout le reste est refusé. Droits : `policies/rego/mcp_sentinel/rights/data.yaml` ; règles : `authz.rego`.

**Modification des règles.** OPA les lit au démarrage, en lecture seule, et refuse toute écriture par son API. À chaque appel, la passerelle calcule l'empreinte des règles en service et la compare à la dernière version approuvée par `admin approve-policy`. Au moindre écart, elle refuse tout et émet `mcp_policy_changed`.

### REQUIRE_APPROVAL

L'appel n'est pas maintenu en attente. La passerelle le refuse en donnant un numéro de demande, valable 30 minutes. Un humain répond par `admin approve` ou `admin refuse` (la console s'y ajoutera en Phase 10), **jamais l'agent**. L'agent refait ensuite exactement le même appel dans les 15 minutes.

L'accord sert une seule fois. Il est lié à l'agent, à l'utilisateur, à l'outil et à sa définition, à l'empreinte des arguments, à la version des règles et au risque affiché. Il ne lève jamais un refus : OPA et le moteur examinent de nouveau l'appel. Un agent ne peut pas avoir plus de 10 demandes en attente.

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
| ADR-09 | Semgrep hors de l'environnement principal | Conflit de dépendances démontré ([TECH_STACK §4](TECH_STACK.md#4-compatibilité-vérifiée)) |
| ADR-10 | API REST Splunk appelée directement, sans `splunk-sdk` | `splunk-sdk` 3.0.2 exige Python ≥ 3.13 |
| ADR-11 | Webhook Splunk traité comme un simple signal | La documentation ne décrit aucune signature ; le récepteur relit l'alerte par son `sid` via l'API REST |
| ADR-12 | Tests fondés sur des simulateurs déterministes, l'agent LLM servant à la démonstration | Un modèle de langage n'est pas reproductible |
| ADR-13 | Dépôt dans `C:\dev\mcp-sentinel` | `Documents` est synchronisé par OneDrive et le profil utilisateur est déjà un dépôt Git relié à GitHub |
| ADR-14 | Mots de passe dans `~/.config/mcp-sentinel/secrets` (Ubuntu), montés comme secrets Docker | Hors du dépôt, absents de l'environnement des conteneurs et de `docker inspect` |
| ADR-15 | Rôle PostgreSQL `sentinel` sans privilège d'administration | Une faille du backend ne donne pas le contrôle du serveur de base de données |
| ADR-16 | Aucune version publiée depuis moins de 7 jours | Réduit le risque d'adopter un paquet piégé (R-15) |
| ADR-17 | Ollama et l'agent IA dans Docker, sur réseaux internes, et non sous Windows | Sous Windows, l'agent n'aurait pu joindre le serveur vulnérable qu'en publiant son port ; le modèle n'a ainsi aucun accès à Internet |
| ADR-18 | Fausses clés du laboratoire calculées à l'exécution | Détectables comme de vraies clés, sans jamais figurer dans le dépôt |
| ADR-19 | Rôle PostgreSQL `sentinel_gateway`, distinct du propriétaire | La passerelle est exposée aux agents : elle ajoute au journal sans pouvoir le lire, le modifier ni l'effacer, ne crée pas de jeton et ne lève pas de quarantaine |
| ADR-20 | Catalogue d'outils approuvé, versionné dans Git (`policies/gateway/catalog.json`) | Les agents reçoivent la définition relue par un humain, jamais celle du serveur ; tout écart isole l'outil |
| ADR-21 | `correlation_id` toujours créé par la passerelle | Repris de l'agent, il lui permettrait de brouiller l'enquête ; son `traceparent` est gardé à part, comme indice |
| ADR-22 | Passerelle non publiée sur Windows | Aucun client n'en a besoin ; elle n'a ainsi aucune sortie vers Internet |
| ADR-23 | Jetons opaques d'une heure, émis par une commande, sans serveur OAuth | Un serveur d'autorisation serait disproportionné ici ; un jeton opaque se révoque immédiatement |
| ADR-24 | Score = somme de points publiés, plafonnée à 100. 40 : approbation humaine. 70 : refus | Chaque décision s'explique par la liste de ses règles ; aucun modèle à interpréter |
| ADR-25 | Le moteur peut seulement durcir la décision du contrôle d'accès | Une détection contournée ne donne aucun droit |
| ADR-26 | Passé de la session enregistré dans `agent_sessions` | La passerelle ne peut pas relire son journal (ADR-19) ; un redémarrage n'efface pas une session exposée |
| ADR-27 | Presidio sans modèle de langue : clés de contrôle et formats seulement | Résultats reproductibles, 129 Mo de mémoire pour la passerelle. Contrepartie : ni noms, ni adresses postales |
| ADR-28 | Passage suspect retiré, reste du document rendu | Bloquer tout le document rendrait l'agent inutilisable au premier faux positif |
| ADR-29 | Droit effectif = droits de l'agent **et** de l'utilisateur | Un agent ne prête pas ses droits à une personne qui ne les a pas (*confused deputy*) |
| ADR-30 | Version des règles approuvée en base, hors de Git, et vérifiée à chaque appel | Modifier les fichiers et relancer OPA ne suffit pas : il faut aussi un humain, dont le nom reste au journal |
| ADR-31 | Règles montées en lecture seule dans l'image officielle d'OPA, sans image à construire | L'image reste celle de l'éditeur, épinglée ; les règles relues sont exactement celles du dépôt |
| ADR-32 | Tests avec le vrai programme OPA, extrait de l'image épinglée | Une imitation aurait pu accepter ce qu'OPA refuse |
| ADR-33 | Application Splunk versionnée dans Git, montée en lecture seule | Une règle modifiée dans l'interface échapperait à la relecture et aux tests |
| ADR-34 | Règles SPL rejouées sur sept jours **d'indexation**, une seule alerte par `alert_key` | Un événement en retard ou un PC éteint ne fait manquer aucune attaque ; une attaque qui dure ne donne pas dix alertes |
| ADR-35 | Récepteur d'alertes dans un service à part, avec un compte Splunk qui ne lit aucun événement | Le webhook n'est pas signé et Splunk doit pouvoir le joindre : ce service ne doit rien exposer d'autre |
| ADR-36 | Rattrapage sur la liste des alertes déclenchées, et non sur la dernière exécution de chaque règle | Splunk efface les résultats des exécutions sans alerte ; un signal perdu serait resté perdu |
| ADR-37 | Splunk sans DNS ni sortie Internet ; copie privée de la clé TLS faite par `splunk-prepare` | L'application n'a rien à envoyer à l'extérieur. Sa base interne refuse une clé qui ne lui appartient pas |
| ADR-38 | Tests des règles dans le vrai Splunk, événements marqués `environment=test-…` | Une imitation de SPL n'aurait rien prouvé. Les tests ne modifient ni les alertes ni les tableaux de bord |
| ADR-39 | Phase 7 dans Splunk, avec MITRE ATLAS, sans OpenCTI | Demande de l'utilisateur : garder Splunk allumé et ne rien payer. Splunk et OpenCTI ne tiennent pas ensemble dans 16 Go ([R-01](RISKS.md#r-01--mémoire-du-pc)). **Écart avec le cahier des charges**, qui prévoyait OpenCTI |
| ADR-40 | Catalogue ATLAS dans le dépôt, fabriqué par `scripts/update-atlas.sh` | Aucun service n'a besoin d'Internet. L'empreinte de la publication est vérifiée, et Splunk et le récepteur lisent le même fichier |
| ADR-41 | Contexte écrit à la réception de l'alerte, et relu dans le catalogue à l'affichage | Le premier prouve ce que l'on savait ce jour-là, le second profite des mises à jour |
| ADR-42 | Incidents dans MCP Sentinel et Splunk, sans TheHive ni Cortex | Choix de l'utilisateur, pour garder Splunk allumé sans rien payer ([R-01](RISKS.md)). **Écart avec le cahier des charges**, qui prévoyait ces deux outils |
| ADR-43 | Un incident par agent, à défaut par serveur, et non par alerte | Une attaque lève souvent plusieurs alertes : l'analyste traite l'attaque, pas la liste |
| ADR-44 | Le récepteur ouvre et complète un incident, mais n'a pas le droit de le clore | Une clôture passe par la commande d'administration. PostgreSQL la refuse au récepteur |
| ADR-45 | Automatisation dans MCP Sentinel, sans Shuffle | Même raison que l'ADR-42 : Shuffle demande au moins 4 Go, et Splunk reste allumé. **Écart avec le cahier des charges** |
| ADR-46 | L'automatisation propose ; l'accord d'un humain et l'action se font dans la même transaction | Aucune action ne peut partir sans décision, ni une décision rester sans effet. PostgreSQL refuse à l'automatisation d'approuver et de toucher aux jetons |
| ADR-47 | Scénarios déclenchés par l'état de l'incident, et non par un message | Un arrêt ou une panne ne fait manquer aucun incident : il est traité au passage suivant |
| ADR-48 | L'interface est construite dans l'image du backend, qui la sert avec l'API | Une seule adresse : pas de CORS, et une politique de contenu qui n'autorise que ses propres fichiers. HTTP suffit, car le port n'écoute que sur `127.0.0.1` : rien ne quitte le PC. Derrière un accès distant, il faudrait HTTPS |
| ADR-49 | Alertes et incidents lus dans PostgreSQL, événements lus dans Splunk | Chacun est lu là où il fait foi. Les chiffres de la console se retrouvent donc dans Splunk, et chaque recherche peut s'y ouvrir |
| ADR-50 | La console a son compte Splunk en lecture et son rôle PostgreSQL | Une console compromise ne lit que les index du projet, n'émet aucun jeton et ne récrit aucun historique |
| ADR-51 | Comptes créés en ligne de commande, sans inscription ni mot de passe par défaut | Personne ne peut se donner un accès depuis le navigateur. Le premier compte suppose un accès au PC |
| ADR-52 | Approuver des règles et lever une quarantaine demandent le rôle `admin` ; approuver des règles redemande aussi le mot de passe | Ce sont les deux gestes qui rouvrent un accès. Une session laissée ouverte ne suffit pas à changer les règles |
| ADR-53 | La console et les commandes appellent les mêmes fonctions (`backend/services`) | Mêmes refus, même journal, quel que soit le chemin |
| ADR-54 | Ni React Router, ni TanStack Query, ni Recharts. Remplacé en partie par l'ADR-59 | Neuf pages, des lectures simples et deux formes de graphique : environ 300 lignes suffisent, sans dépendance de plus à surveiller |
| ADR-55 | Une recherche ne rend que les documents que l'agent pourrait lire lui-même, selon les mêmes règles d'OPA | Le droit de chercher ne doit pas devenir le droit de tout lire. Les autres documents sont retirés sans le dire à l'agent : le lui dire révélerait qu'ils contiennent le mot cherché |
| ADR-56 | Splunk prévient de nouveau quand l'état d'une attaque change (`alert_state`), et non à chaque passage de la règle | Splunk efface les résultats qu'il tait : relire la dernière exécution d'une règle ne montre donc pas qu'une attaque continue (constaté sur Splunk 10.6) |
| ADR-57 | Une seule analyse de contenu à la fois dans la passerelle, avec un tour par agent | Les analyses en parallèle se gênent dans un même processus Python : 172 par seconde l'une après l'autre, 15 avec dix à la fois. Un agent bavard ne prend pas le tour des autres |
| ADR-58 | La passerelle reste un processus unique | Ses quotas et ses compteurs sont en mémoire : plusieurs processus les compteraient chacun de leur côté, et les limites seraient plus larges qu'annoncé |
| ADR-59 | Interface sur Base UI, TanStack Query et TanStack Table, sans changer la politique du navigateur | Fenêtres, listes et menus accessibles au clavier sont longs à écrire juste. Ces bibliothèques ont été essayées sous la politique stricte avant d'être retenues : aucune infraction. Toujours pas de React Router : l'historique du navigateur suffit |
| ADR-60 | L'interface est essayée dans un vrai navigateur, avec la politique lue dans le code du serveur | Un test unitaire ne voit ni un débordement, ni un contraste trop faible, ni un script bloqué |
| ADR-61 | Mise à jour en direct par SSE et `NOTIFY` de PostgreSQL, sans WebSocket ni file de messages | La console n'a rien à recevoir du navigateur par ce canal. PostgreSQL voit toutes les écritures, d'où qu'elles viennent, et n'annonce qu'une transaction réussie. Aucun service de plus à surveiller |
| ADR-62 | Une annonce porte un nom, jamais un contenu | Chaque lecture repasse par les contrôles de l'API : le flux ne peut rien révéler à qui n'y a pas droit |
| ADR-63 | La priorité d'un incident est vide en base tant que personne ne la choisit | Elle suit alors la gravité, même si l'attaque s'aggrave. Un choix humain n'est jamais écrasé |
| ADR-64 | L'essai d'une règle interroge OPA sans passer par la passerelle | Aucun chemin ne mène à un outil : ni accord, ni quota, ni appel. L'essai porte son propre type d'événement, et aucune règle de détection ne le prend pour une attaque |
| ADR-65 | ECharts pour la seule chronologie ; les autres dessins sont en HTML et SVG | Se rapprocher parmi des centaines de points est long à écrire juste. Une grille ou un graphe de quelques cases reste lisible par un lecteur d'écran et ne coûte aucun octet de bibliothèque |
| ADR-66 | Les liens entre agents, outils et ressources sont comptés par Splunk sur tous les appels, à part de la liste des appels | Un graphe tiré des 500 derniers appels serait faux sans le dire dès le 501e |
| ADR-67 | Pas de carte du monde | Les agents du laboratoire n'ont pas de position : une carte serait inventée. Le graphe montre ce que l'on sait vraiment |

## 5. Sessions et corrélation

| Champ | Origine | Usage |
|---|---|---|
| `agent_id` | Jeton authentifié | Identité fiable, clé principale de corrélation |
| `user_id` | Jeton authentifié | Personne pour qui l'agent agit |
| `session_id` | Passerelle : identifiant aléatoire lié au jeton, renouvelé après 15 min d'inactivité ou 8 h | Regroupe les appels d'une même activité |
| `correlation_id` | Passerelle, un par appel ; rendu à l'agent comme référence | Relie tous les événements d'un même appel |
| `client_trace_id`, `declared_client` | Agent, donc non fiables | Indices pour l'enquête |
| `event_id` | UUID généré à l'écriture | Dédoublonnage dans Splunk |

L'agent ne fournit ni son identité ni sa session : il ne peut donc ni les omettre ni les falsifier.

## 6. Événements et ingestion Splunk

Le schéma du cahier des charges (§11) est conservé et complété. Référence : `backend/gateway/events.py`, décrite champ par champ dans [champs.md](splunk/documentation/champs.md). Les valeurs des arguments et des réponses n'y figurent jamais : empreinte, types et tailles seulement. Le moteur ajoute `risk_score`, `detections[]` (règle, points, confiance, indices sans extrait du texte), `atlas_techniques[]` et `engine_version`. Le contrôle d'accès ajoute `user_id`, `policy_id`, `policy_hash`, `decision_source`, `reason` et `approval_id`.

| Événement | Moment |
|---|---|
| `mcp_tool_decision` | Avant toute exécution, pour chaque appel |
| `mcp_tool_execution` | Après l'exécution : résultat, taille, durée |
| `mcp_tools_listed` | Liste des outils demandée |
| `mcp_authentication_failed`, `mcp_request_rejected`, `mcp_requests_throttled` | Refus à la porte d'entrée |
| `mcp_tool_quarantined`, `mcp_tool_released` | Définition modifiée, puis levée par un humain |
| `mcp_approval_requested`, `mcp_approval_granted`, `mcp_approval_refused` | Demande d'accord et réponse d'un humain. L'usage de l'accord figure dans `mcp_tool_decision` |
| `mcp_policy_changed`, `mcp_policy_approved` | Règles en service jamais approuvées, puis approuvées par un humain |
| `mcp_token_issued`, `mcp_token_revoked` | Vie des jetons |
| `mcp_alert_received` | Alerte d'une règle SPL reçue de Splunk : règle, clé, constat, événements associés |
| `mcp_events_requeued` | Événements refusés par Splunk, renvoyés par un humain |

| Index | Sourcetypes | Contenu |
|---|---|---|
| `mcp_gateway` | `mcp:gateway`, `mcp:agent` | Événements autorisés ou neutres, de gravité faible ou informative |
| `mcp_security` | `mcp:gateway`, `mcp:agent` | Refus, demandes d'approbation, gravité moyenne ou plus |
| `mcp_detection` | `mcp:security` | Un événement par constat de détecteur, relié à son appel |
| `mcp_audit` | `mcp:policy` | Approbations, règles d'accès, jetons, quarantaines |
| `mcp_incidents` | `mcp:incident` | Alertes reçues, et chaque geste sur un incident |
| `mcp_threat_intel` | `mcp:threat` | Contexte MITRE ATLAS de chaque alerte : source, version, date, péremption |

Un événement va dans un seul des index `mcp_gateway`, `mcp_security`, `mcp_audit` et `mcp_incidents`. Le contenu et l'usage sont décrits dans [SPLUNK_GUIDE.md](SPLUNK_GUIDE.md).

**Garantie de livraison : au moins une fois.** Une ligne ne quitte l'outbox qu'après l'accusé HEC. Un doublon reste possible après une coupure ; les recherches dédoublonnent sur `event_id`.

| Réponse HEC | Classement | Action |
|---|---|---|
| Réseau, délai dépassé, HTTP 500, 503 (codes 8, 9, 18, 19, 20, 23), HTTP 429 (26, 27) | Temporaire | Réessai, attente exponentielle avec gigue, plafonnée |
| HTTP 200 avec codes 24, 25 | Avertissement | Ralentir l'envoi |
| HTTP 401/403 (1, 2, 3, 4), codes 7, 10, 11, 14, 16, 21, 22 et tout code inconnu | Configuration | Suspendre l'envoi, **conserver** les événements, l'afficher dans `admin delivery-status` |
| HTTP 400 (5, 6, 12, 13, 15), HTTP 413 | Permanent | Événement isolé, conservé avec son motif, renvoyé par `admin retry-rejected` |

Ce classement est notre interprétation : Splunk publie les codes sans dire lesquels réessayer.

**Retour des alertes.** Une règle planifiée lève une alerte ; le webhook prévient le service `alerts`, qui relit le résultat par l'API REST, l'inscrit dans `splunk_alerts` (une ligne par `alert_key`) et journalise `mcp_alert_received`. Toutes les cinq minutes et au démarrage, il relit aussi la liste des alertes déclenchées. Quand une attaque dure, Splunk prévient de nouveau et la même ligne est complétée (ADR-56).

## 7. Réseaux

| Réseau Docker | Type | Membres |
|---|---|---|
| `console` | publié sur `127.0.0.1`, sans sortie | console, et Splunk pour son interface Web |
| `lab_agents` | interne | simulateur, agent IA, passerelle |
| `mcp_backend` | interne | passerelle, serveur MCP de laboratoire, `admin` (commandes d'un humain) |
| `llm` | interne | agent, Ollama |
| `download` | sortie Internet | téléchargement ponctuel du modèle, aucun autre service |
| `control` | interne | passerelle, OPA, `admin`, console |
| `data` | interne | passerelle, `admin`, console, expéditeur, récepteur d'alertes, PostgreSQL |
| `siem` | interne | expéditeur, récepteur d'alertes, console, Splunk |

## 8. Ports

Tous les ports publiés sont liés à `127.0.0.1`. Au 2026-12-22, aucun n'est occupé ni réservé par Windows sur la machine cible.

| Port hôte | Service | Phase | Publié |
|---|---|---|---|
| 5173 | Interface pendant son développement, hors Docker | 10 | oui |
| 8100 | Gateway, chemin `/mcp` | 3 | non |
| 8200 | Console : interface et API | 3 | oui |
| 8000 | Splunk Web | 6 | oui |
| 8088 | Splunk HEC (HTTPS) | 6 | non |
| 8089 | Splunk REST (HTTPS) | 6 | non |
| 8300 | Récepteur d'alertes | 6 | non |
| 11434 | Ollama | 2 | non |
| 9100 | Serveur MCP de laboratoire | 2 | **jamais** |
| 8181 | OPA | 5 | non |
| 5432 | PostgreSQL | 1 | non |


## 9. Mémoire

Machine : 15,8 Go de RAM, 4 cœurs / 8 threads. Mesures en Phase 6, pendant les essais : Splunk 2,4 Go, passerelle 0,13, récepteur 0,08, expéditeur 0,06, OPA 0,06, PostgreSQL 0,04. Le tableau donne les plafonds.

| Profil Compose | Contenu | Mémoire |
|---|---|---|
| `core` et `siem` | Splunk 3,5 ; passerelle, backend et PostgreSQL 0,5 chacun ; laboratoire, expéditeur et récepteur 0,25 chacun ; OPA 0,125 | **≈ 5,9 Go** (plafond WSL : 8 Go) |

Conséquences :

- **Phases 1 à 6 : réalisables sur cette machine**, en fermant Chrome pendant l'usage de Splunk (Chrome occupe 5,7 Go et il reste 2 Go libres au moment de l'audit).
- **Phase 7 : aucune mémoire de plus**, le contexte ATLAS est un fichier de 180 Ko lu par Splunk (ADR-39).
- **Phase 8 : aucune mémoire de plus**, les incidents sont dans PostgreSQL (ADR-42).
- **Phase 9 : aucun service de plus**, l'automatisation tourne à côté du récepteur d'alertes (ADR-45).
- **Phase 10 : aucun service de plus**, l'interface est servie par le backend (ADR-48).

## 10. Stockage

Disque `C:` : 120,7 Go libres sur 455,9 (SSD NVMe). Hors chiffres officiels signalés, ce sont des estimations.

| Poste | Prévision |
|---|---|
| Ubuntu, Docker, images du socle | 15 Go |
| Index Splunk, plafonnés par `maxTotalDataSizeMB` | 5 Go |
| PostgreSQL et outbox | 2 Go |
| Ollama : image et modèle (3,5 Go compressés + 2,1 Go) | 8 Go |
| **Sous-total phases 1 à 6** | **30 Go** |
| **Total** | **30 Go** |

Les données vivent dans des volumes nommés (ext4), jamais sur `/mnt/c`.

## 11. Ajustements proposés à l'arborescence

| Cible du cahier des charges | Proposition | Raison |
|---|---|---|
| `splunk/{indexes,sourcetypes,saved_searches,alerts,dashboards,queries}` et `splunk/app/default` | Une application `splunk/apps/mcp_sentinel/` | Splunk lit `default/*.conf` ; dupliquer créerait des divergences |
| `splunk/documentation/` | Dictionnaire des champs seulement ; le reste dans [SPLUNK_GUIDE.md](SPLUNK_GUIDE.md) et [DETECTION_RULES.md](DETECTION_RULES.md) | Un seul endroit à tenir à jour |
| – | `splunk/apps/mcp_sentinel_server/` | Réglages du serveur (HEC, rôles, chiffrement), séparés de l'application que voit l'analyste |
| `splunk/app/local/` | Exclu de Git | Contient les secrets et la configuration locale |
| `frontend/{components,pages,services}` | Sous `frontend/src/`, les pages dans `features/<domaine>/` | Convention Vite et TypeScript. Une page et ce qui ne sert qu'à elle restent ensemble |
| – | `tools/requirements/` | Environnements isolés de Semgrep et de l'agent de laboratoire |
| `laboratory/normal_scenarios/` | Ajouté à côté de `attack_scenarios/` | Les témoins négatifs des règles de détection |
| `infrastructure/compose/` | Un seul `docker-compose.yml` à la racine, avec profils | Un fichier par profil dupliquerait les réseaux et les secrets |
| `frontend/dashboard/` | Regroupé dans `frontend/src/features/overview/` | Le tableau de bord est une page |
| – | `infrastructure/postgres/` | Création du rôle applicatif |

Un fichier `.gitkeep` marque les dossiers dont la phase n'a pas commencé.
