# MCP Sentinel

Passerelle de sécurité pour agents IA utilisant le Model Context Protocol (MCP), avec détection d'attaques et supervision SOC dans Splunk.

> **État : Phase 9 sur 12.** La passerelle authentifie les agents, fait juger chaque appel par OPA, demande l'accord d'un humain pour les actions, calcule un score de risque et masque les secrets des réponses. Tout est envoyé à Splunk, où quinze règles lèvent des alertes, expliquées par le catalogue MITRE ATLAS. Les plus graves ouvrent un incident : l'automatisation rassemble le contexte, prévient l'analyste et prépare une réponse, qu'un humain approuve ou refuse. Six tableaux de bord servent à l'enquête. **La détection des injections de prompt reste partielle** ([limites](SECURITY_DESIGN.md#limites-de-détection)). Suivi : [PROGRESS.md](PROGRESS.md).

## Démarrer

Prérequis : Windows 11 avec WSL 2, Node 24, 16 Go de RAM. Commandes PowerShell, à lancer depuis la racine du dépôt.

```powershell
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

Lancer la pile, puis l'interface dans un second terminal :

```powershell
wsl -d Ubuntu-24.04 -- docker compose up --build
npm --prefix frontend ci
npm --prefix frontend run dev
```

- Interface : <http://127.0.0.1:5173>
- API : <http://127.0.0.1:8200/api/docs>

**Garder le terminal de la pile ouvert.** WSL s'arrête quand plus aucun terminal Ubuntu n'est actif, et les conteneurs avec lui. `Ctrl+C` arrête la pile ; les données sont conservées.

Limiter la mémoire de WSL dans `%USERPROFILE%\.wslconfig` :

```ini
[wsl2]
memory=8GB
```

## Splunk

Il se lance avec le reste de la pile, après lecture et acceptation de ses conditions : [SPLUNK_GUIDE.md](SPLUNK_GUIDE.md).

```powershell
wsl -d Ubuntu-24.04 -- docker compose --profile core --profile siem up --build
```

- Tableaux de bord : <http://127.0.0.1:8000>
- Règles et seuils : [DETECTION_RULES.md](DETECTION_RULES.md)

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

Base créée avant la Phase 6 : relancer `scripts/setup-dev.sh`, démarrer `postgres`, puis exécuter une fois `docker compose exec postgres bash /docker-entrypoint-initdb.d/20-roles.sh`.

## Vérifier

```powershell
wsl -d Ubuntu-24.04 -- bash scripts/check.sh
wsl -d Ubuntu-24.04 -- bash scripts/evaluate-detection.sh   # qualité de la détection
wsl -d Ubuntu-24.04 -- bash scripts/test-splunk.sh          # règles, alertes et tableaux de bord, Splunk démarré
npm --prefix frontend run check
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
| [TESTING.md](TESTING.md) | Tests et résultats |
| [CHANGELOG.md](CHANGELOG.md) | Changements |
| [SPLUNK_GUIDE.md](SPLUNK_GUIDE.md) | Installer, consulter et dépanner Splunk |
| [INCIDENT_RESPONSE.md](INCIDENT_RESPONSE.md) | Traiter un incident, de l'alerte à la clôture |
| [champs.md](splunk/documentation/champs.md) | Sens de chaque champ des événements |
| [DETECTION_RULES.md](DETECTION_RULES.md) | Les quinze règles : but, seuil, réaction, limites |

Licence du projet : à choisir avant la publication (Phase 12).
