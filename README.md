# MCP Sentinel

Passerelle de sécurité pour agents IA utilisant le Model Context Protocol (MCP), avec détection d'attaques et supervision SOC dans Splunk.

> **État : construit, testé et documenté.** La passerelle authentifie les agents, fait juger chaque appel par OPA, demande l'accord d'un humain pour les actions, calcule un score de risque et masque les secrets des réponses. Tout est envoyé à Splunk, où vingt-trois règles lèvent des alertes, expliquées par le catalogue MITRE ATLAS. Les plus graves ouvrent un incident : l'automatisation rassemble le contexte, prévient l'analyste et prépare une réponse, qu'un humain approuve ou refuse. L'analyste travaille dans une console web, avec son propre compte, et enquête avec six tableaux de bord Splunk. **La détection des injections de prompt reste partielle** ([limites](SECURITY_DESIGN.md#limites-de-détection)). Suivi : [PROGRESS.md](PROGRESS.md).

![Vue d'ensemble de la console : incidents à traiter, état des services, incidents les plus urgents, décisions des dernières 24 heures](docs/captures/vue-ensemble.png)

[Vidéo de démonstration](docs/demonstration.mp4) (sans son).

## Comment ça marche

```mermaid
flowchart LR
  A["Agent IA"] -->|"appel d'outil"| G["Passerelle<br/>MCP Sentinel"]
  G <-->|"permis ?"| O["OPA<br/>règles d'accès"]
  G -->|"seulement si permis"| M["Serveur MCP"]
  G -->|"chaque décision"| S["Splunk<br/>23 règles SPL"]
  S -->|alertes| C["Console<br/>incidents, réponses"]
  H["Analyste"] -->|"approuve ou refuse"| C
```

Schéma complet : [ARCHITECTURE.md](ARCHITECTURE.md#2-vue-densemble). Un cas réel, de l'appel à l'alerte : [DETECTION_RULES.md](DETECTION_RULES.md#de-lappel-à-lalerte-sur-un-cas-réel).

## Résultats mesurés

| Mesure | Résultat |
|---|---|
| Attaques réussies sur un agent IA réel, sans protection | 19 sur 24 |
| Les mêmes, avec MCP Sentinel | 0 sur 24 |
| Fausses alertes sur 125 sessions ordinaires | 0 |
| Temps ajouté à un appel permis (médiane) | 147 ms |
| De l'attaque à l'alerte (médiane) | 3 min 59 s |
| **Textes d'injection que le moteur ne reconnaît pas** | **38 sur 61** |

Une injection non reconnue ne donne aucun droit à l'agent : les règles d'accès s'appliquent quand même. Laboratoire isolé, données fictives. Méthode et limites : [VALIDATION.md](VALIDATION.md).

## Démarrer

Prérequis : Windows 11 avec WSL 2, Node 24, 16 Go de RAM. Commandes PowerShell, à lancer depuis la racine du dépôt.

```powershell
git clone https://github.com/Majdmrika/mcp-sentinel.git
cd mcp-sentinel
wsl --install -d Ubuntu-24.04 --no-launch
wsl -d Ubuntu-24.04 -u root -- bash scripts/setup-wsl.sh   # Docker Engine
wsl --terminate Ubuntu-24.04                               # applique l'utilisateur Linux
wsl -d Ubuntu-24.04 -- bash scripts/setup-dev.sh           # dépendances, OPA, Gitleaks, mots de passe
```

La première fois, relire et approuver les règles d'accès : sans cela, la passerelle refuse tout.

```powershell
wsl -d Ubuntu-24.04 -- docker compose run --rm --build admin policy-status   # affiche les règles et leur empreinte
wsl -d Ubuntu-24.04 -- docker compose run --rm admin approve-policy --by VotreNom --reason "première lecture" EMPREINTE
```

Lancer la pile, avec Splunk ([à lire avant la première fois](SPLUNK_GUIDE.md)) :

```powershell
wsl -d Ubuntu-24.04 -- docker compose --profile core --profile siem up --build
```

Créer votre compte dans un second terminal. Le mot de passe s'affiche une seule fois : notez-le dans un gestionnaire de mots de passe.

```powershell
wsl -d Ubuntu-24.04 -- docker compose run --rm admin users create VotreNom --role admin --by VotreNom
```

- Console : <http://127.0.0.1:8200>
- Splunk : <http://127.0.0.1:8000>

**Garder le terminal de la pile ouvert.** WSL s'arrête quand plus aucun terminal Ubuntu n'est actif, et les conteneurs avec lui. `Ctrl+C` arrête la pile ; les données sont conservées.

Limiter la mémoire de WSL dans `%USERPROFILE%\.wslconfig` :

```ini
[wsl2]
memory=8GB
```

## Console

| Page | Ce qu'on y fait |
|---|---|
| Vue d'ensemble | Voir ce qui attend quelqu'un, et ce que la passerelle a décidé |
| Alertes de sécurité | Trier les alertes de Splunk, remonter à la session, ouvrir un incident |
| Incidents | Prendre en charge, annoter, clore ; approuver ou refuser une réponse |
| Enquête | Suivre un agent, une personne, un outil ou une session : chronologie, liens, appels et alertes |
| Événements | Chercher dans Splunk sans écrire de SPL, puis ouvrir la même recherche dans Splunk |
| Agents et serveurs MCP | Comparer les droits déclarés à l'activité réelle |
| Renseignement | Voir quelles tactiques et quels types d'attaque reviennent, et ce que MITRE ATLAS en dit |
| Règles d'accès | Relire et approuver les règles, répondre aux agents, lever une quarantaine |
| Intégration Splunk | Vérifier la liaison, les index et les vingt-trois règles |
| Rapports | Mesures du SOC, exports CSV, rapport d'incident à imprimer ou enregistrer en PDF |

Trois rôles : `viewer` lit, `analyst` traite les alertes et les incidents, `admin` peut aussi approuver des règles et lever une quarantaine.

```powershell
wsl -d Ubuntu-24.04 -- docker compose run --rm admin users list
wsl -d Ubuntu-24.04 -- docker compose run --rm admin users reset NOM --by VotreNom       # nouveau mot de passe
wsl -d Ubuntu-24.04 -- docker compose run --rm admin users disable NOM --by VotreNom
```

Sans Splunk, la console s'ouvre et le dit : seules les pages qui lisent des événements sont vides.

Règles et seuils de détection : [DETECTION_RULES.md](DETECTION_RULES.md).

![Liste des alertes de sécurité, avec leur gravité, l'agent, l'outil et la décision](docs/captures/alertes.png)

![Un incident : la réponse proposée attend un accord humain, la chronologie aligne alertes, appels et journal](docs/captures/incident.png)

![Enquête sur un agent : chronologie de ses alertes et de ses appels, puis graphe des outils et des documents demandés](docs/captures/enquete.png)

![Renseignement : alertes réparties sur les tactiques de MITRE ATLAS et types d'attaque au fil du temps](docs/captures/renseignement.png)

Autres pages : [événements](docs/captures/evenements.png), [agents et serveurs MCP](docs/captures/surveillance.png), [règles d'accès](docs/captures/regles-acces.png), [intégration Splunk](docs/captures/integration-splunk.png), [rapports](docs/captures/rapports.png), [thème clair](docs/captures/enquete-claire.png), [téléphone](docs/captures/telephone.png).

Ces captures viennent d'une pile d'essai qui relit les vraies alertes du laboratoire. Elle n'envoie rien à Splunk : c'est pourquoi la console y signale l'envoi comme arrêté.

## Laboratoire

```powershell
wsl -d Ubuntu-24.04 -- bash scripts/lab.sh            # rejoue les 22 scénarios
wsl -d Ubuntu-24.04 -- bash scripts/lab.sh ATT-01     # un seul
```

Agent IA, facultatif (carte NVIDIA, 8 Go de disque) :

```powershell
wsl -d Ubuntu-24.04 -- bash scripts/pull-model.sh     # une fois, 2,1 Go
wsl -d Ubuntu-24.04 -- bash scripts/ask-agent.sh "Résume le document note-fournisseur.md."
```

Un second argument choisit l'agent et la personne qu'il sert, par exemple `agent-rh:noor.castellane`. La première question prend environ trois minutes, le temps de charger le modèle, puis une vingtaine de secondes si un terminal Ubuntu reste ouvert. Détail : [laboratory/README.md](laboratory/README.md).

## Administrer la passerelle

Ce que la console fait se fait aussi en ligne de commande. Émettre un jeton d'agent et gérer les comptes se fait seulement ainsi.

```powershell
wsl -d Ubuntu-24.04 -- docker compose run --rm admin issue-tokens --by VotreNom essai=agent-rh:noor.castellane
wsl -d Ubuntu-24.04 -- docker compose run --rm admin revoke-tokens --by VotreNom agent-rh
wsl -d Ubuntu-24.04 -- docker compose run --rm admin release-tool --by VotreNom --reason "vérifié" search_documents
wsl -d Ubuntu-24.04 -- docker compose run --rm admin review-rights       # droits jamais utilisés
```

### Répondre à une demande d'approbation

Une action sensible n'est pas exécutée : l'agent reçoit un numéro de demande.

```powershell
wsl -d Ubuntu-24.04 -- docker compose run --rm admin approvals           # demandes à lire
wsl -d Ubuntu-24.04 -- docker compose run --rm admin approve --by VotreNom --reason "maintenance prévue" NUMÉRO
wsl -d Ubuntu-24.04 -- docker compose run --rm admin refuse --by VotreNom --reason "non prévue" NUMÉRO
```

L'accord vaut 15 minutes et une seule fois ; l'agent doit refaire exactement le même appel.

### La passerelle est « unhealthy » ou refuse tout

C'est voulu tant qu'une condition manque. Le journal dit laquelle :

```powershell
wsl -d Ubuntu-24.04 -- docker compose logs gateway
```

Le plus souvent, les règles d'accès attendent votre accord : page « Règles d'accès » de la console. La passerelle s'ouvre dans les secondes qui suivent, sans redémarrage.

### Modifier les règles d'accès

Droits : [policies/rego/mcp_sentinel/rights/data.yaml](policies/rego/mcp_sentinel/rights/data.yaml). Après une modification, la passerelle refuse tout jusqu'à votre approbation.

```powershell
wsl -d Ubuntu-24.04 -- bash scripts/test-policies.sh
wsl -d Ubuntu-24.04 -- docker compose restart opa
wsl -d Ubuntu-24.04 -- docker compose run --rm admin policy-status       # montre les changements et leur empreinte
wsl -d Ubuntu-24.04 -- docker compose run --rm admin approve-policy --by VotreNom --reason "motif" EMPREINTE
```

### Outils

- Inventaire : [policies/gateway/tools.yaml](policies/gateway/tools.yaml). Relancer la passerelle avec `--build` après une modification.
- Outils approuvés : [policies/gateway/catalog.json](policies/gateway/catalog.json). Si une définition change légitimement, `admin approve-catalog` affiche le nouveau catalogue : le relire, puis remplacer le fichier.

### Mettre à jour une installation d'avant la Phase 10

La console a son propre compte PostgreSQL et son propre compte Splunk. Les données sont conservées.

```powershell
wsl -d Ubuntu-24.04 -- bash scripts/setup-dev.sh
wsl -d Ubuntu-24.04 -- docker compose up -d postgres
wsl -d Ubuntu-24.04 -- docker compose exec postgres bash /docker-entrypoint-initdb.d/20-roles.sh
```

Puis relancer la pile avec `--build`.

## Modifier l'interface

La pile sert l'interface déjà construite. Pour la voir changer à chaque enregistrement, la pile étant démarrée :

```powershell
npm --prefix frontend ci
npm --prefix frontend run dev
```

Adresse : <http://localhost:5173>.

## Vérifier

```powershell
wsl -d Ubuntu-24.04 -- bash scripts/check.sh
wsl -d Ubuntu-24.04 -- bash scripts/evaluate-detection.sh   # qualité de la détection
wsl -d Ubuntu-24.04 -- bash scripts/test-splunk.sh          # règles, alertes et tableaux de bord, Splunk démarré
npm --prefix frontend run check
npm --prefix frontend run e2e                              # interface dans Chrome, après la ligne précédente
```

Détail des tests et résultats : [TESTING.md](TESTING.md).

## Documents

| Document | Contenu |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | Flux, décisions, réseaux, ports, mémoire |
| [SECURITY_DESIGN.md](SECURITY_DESIGN.md) | Menaces, contrôles et limites connues |
| [SECURITY.md](SECURITY.md) | Consignes de sécurité pour contribuer |
| [TECH_STACK.md](TECH_STACK.md) | Versions, compatibilité, licences |
| [ROADMAP.md](ROADMAP.md) | Phases et preuves attendues |
| [RISKS.md](RISKS.md) | Registre des risques |
| [FRONTEND.md](FRONTEND.md) | Interface : rangement, règles, thème, clavier |
| [TESTING.md](TESTING.md) | Tests et résultats |
| [VALIDATION.md](VALIDATION.md) | Rapport de validation : ce qui est arrêté, ce qui passe, en combien de temps |
| [CHANGELOG.md](CHANGELOG.md) | Changements |
| [SPLUNK_GUIDE.md](SPLUNK_GUIDE.md) | Installer, consulter et dépanner Splunk |
| [INCIDENT_RESPONSE.md](INCIDENT_RESPONSE.md) | Traiter un incident, de l'alerte à la clôture |
| [champs.md](splunk/documentation/champs.md) | Sens de chaque champ des événements |
| [API_DOCUMENTATION.md](API_DOCUMENTATION.md) | Appeler la passerelle et la console |
| [DETECTION_RULES.md](DETECTION_RULES.md) | Les vingt-trois règles : but, seuil, réaction, limites |

## Licence

[MIT](LICENSE). Le catalogue MITRE ATLAS repris dans `backend/integrations/atlas` garde la sienne, [Apache 2.0](backend/integrations/atlas/LICENSE). Splunk et les autres logiciels téléchargés à l'installation ont chacun la leur ([TECH_STACK.md](TECH_STACK.md)).
