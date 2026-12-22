# MCP Sentinel

Passerelle de sécurité pour agents IA utilisant le Model Context Protocol (MCP), avec détection d'attaques et supervision SOC dans Splunk.

> **État : Phase 1 sur 12.** Seul le socle existe : API de santé, base de données, page d'état et contrôles de qualité. La passerelle, la détection et Splunk ne sont pas encore développés. Suivi : [PROGRESS.md](PROGRESS.md).

## Démarrer

Prérequis : Windows 11 avec WSL 2, Node 24, 16 Go de RAM. Commandes PowerShell, à lancer depuis la racine du dépôt.

```powershell
wsl --install -d Ubuntu-24.04 --no-launch
wsl -d Ubuntu-24.04 -u root -- bash scripts/setup-wsl.sh   # Docker Engine
wsl --terminate Ubuntu-24.04                               # applique l'utilisateur Linux
wsl -d Ubuntu-24.04 -- bash scripts/setup-dev.sh           # dépendances, Gitleaks, mots de passe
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

## Vérifier

```powershell
wsl -d Ubuntu-24.04 -- bash scripts/check.sh
npm --prefix frontend run check
```

Détail des tests et résultats : [TESTING.md](TESTING.md).

## Documents

| Document | Contenu |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | Flux, décisions, réseaux, ports, mémoire |
| [SECURITY_DESIGN.md](SECURITY_DESIGN.md) | Menaces et contrôles prévus |
| [SECURITY.md](SECURITY.md) | Consignes de sécurité pour contribuer |
| [TECH_STACK.md](TECH_STACK.md) | Versions, compatibilité, licences |
| [ROADMAP.md](ROADMAP.md) | Phases et preuves attendues |
| [RISKS.md](RISKS.md) | Registre des risques |
| [TESTING.md](TESTING.md) | Tests et résultats |
| [CHANGELOG.md](CHANGELOG.md) | Changements |
| [SPLUNK_GUIDE.md](SPLUNK_GUIDE.md), [DETECTION_RULES.md](DETECTION_RULES.md) | Rédigés en Phase 6 |

Licence du projet : à choisir avant la publication (Phase 12).
