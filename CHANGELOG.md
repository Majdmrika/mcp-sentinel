# Changements

## [Non publié]

### Phase 2 – Laboratoire MCP (2026-12-23)

- Serveur MCP de démonstration, volontairement vulnérable et enfermé, avec les cinq outils demandés.
- Client MCP, simulateur déterministe et preuves en JSON.
- Agent IA PydanticAI avec modèle local (Ollama), sans accès à Internet.
- Données synthétiques, quatre agents fictifs et leurs droits de référence.
- Cinq scénarios normaux et six scénarios d'attaque.

### Phase 1 – Initialisation (2026-12-23)

- Dépôt, arborescence et scripts d'installation reproductibles (Ubuntu 24.04, Docker Engine).
- Backend FastAPI : `/api/health/live` et `/api/health/ready`.
- PostgreSQL 18 : rôle applicatif sans privilège, première migration Alembic.
- Interface React : page d'état branchée sur l'API.
- Docker Compose durci, profil `core`.
- Tests, analyse statique, détection de secrets avant commit, intégration continue.

### Phase 0 – Analyse (2026-12-22)

- Architecture, conception de sécurité, stack, risques et feuille de route.
