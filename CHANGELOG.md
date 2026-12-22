# Changements

## [Non publié]

### Phase 1 – Initialisation (2026-12-23)

- Dépôt, arborescence et scripts d'installation reproductibles (Ubuntu 24.04, Docker Engine).
- Backend FastAPI : `/api/health/live` et `/api/health/ready`.
- PostgreSQL 18 : rôle applicatif sans privilège, première migration Alembic.
- Interface React : page d'état branchée sur l'API.
- Docker Compose durci, profil `core`.
- Tests, analyse statique, détection de secrets avant commit, intégration continue.

### Phase 0 – Analyse (2026-12-22)

- Architecture, conception de sécurité, stack, risques et feuille de route.
