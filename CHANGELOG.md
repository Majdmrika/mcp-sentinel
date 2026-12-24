# Changements

## [Non publié]

### Phase 4 – Security Engine (2026-12-24)

- Moteur de sécurité : sept modules, 24 règles, score de risque explicable.
- Réponses inspectées : secrets et données personnelles masqués, instructions suspectes retirées.
- Une session exposée à un contenu suspect exige un humain pour toute opération sensible ; cinq violations la suspendent.
- `admin review-rights` : droits accordés mais jamais utilisés.
- `scripts/evaluate-detection.sh` : mesure reproductible de la détection.
- Réponses limitées à 200 000 caractères au lieu de 1 Mo, pour borner la durée de l'inspection.
- Scénarios ATT-11, ATT-12 et NOR-06 ; ATT-01 et ATT-03 ne laissent plus rien sortir.

### Phase 3 – Gateway (2026-12-24)

- Passerelle MCP : authentification par jeton, sessions, quotas, validation des arguments, contrôle d'accès en refus par défaut.
- Journal durable : décision écrite avant l'exécution, résultat écrit avant la réponse.
- Catalogue d'outils approuvé et quarantaine d'un outil modifié.
- Agents et serveur MCP placés sur des réseaux séparés.
- Commandes d'administration : jetons, quarantaines, catalogue.
- `lab.sh` conserve aussi le journal d'accès du serveur vulnérable, preuve que seule la passerelle lui parle.
- Corrigé : un conteneur arrêté pendant son démarrage était tué au bout de 10 s.
- Scénarios ATT-05, ATT-09 et ATT-10 ; décisions désormais vérifiées pour chaque scénario.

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
