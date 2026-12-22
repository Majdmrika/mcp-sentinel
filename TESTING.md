# Tests

## Lancer

| Portée | Commande (racine du dépôt) | Durée mesurée |
|---|---|---|
| Tout côté Linux, en parallèle | `wsl -d Ubuntu-24.04 -- bash scripts/check.sh` | 46 s |
| Intégration seule, sur un PostgreSQL jetable | `wsl -d Ubuntu-24.04 -- bash scripts/test-integration.sh` | quelques secondes |
| Interface | `npm --prefix frontend run check` | quelques secondes |

Les tests d'intégration refusent de démarrer sur une base dont le nom ne finit pas par `_test` : ils annulent des migrations.

## Résultats de la Phase 1 (2026-12-23)

| Contrôle | Résultat |
|---|---|
| Tests unitaires et de sécurité | 33 réussis, couverture 86 % du backend |
| Tests d'intégration PostgreSQL | 6 réussis |
| Tests de l'interface | 4 réussis |
| ruff, mypy strict, oxlint, tsc | aucune erreur |
| Semgrep (7 jeux de règles) | 0 alerte, après correction de 2 |
| Gitleaks | aucun secret |
| actionlint, shellcheck | aucune erreur (lancés à la main) |
| npm audit | 0 vulnérabilité connue |

**Les contrôles savent échouer.** Défauts introduits volontairement dans une copie jetable :

| Défaut | Détecté par |
|---|---|
| Faux jeton HEC et faux jeton GitHub dans un commit, sous Linux ; faux jeton HEC sous Windows | Gitleaks, commit refusé, valeur masquée |
| Gitleaks absent | commit refusé |
| Port 8200 publié sur toutes les interfaces | `test_compose.py` |
| Modèle ajouté sans migration | `test_models_match_migrations` |
| Commande système construite depuis un paramètre | Semgrep |

**Pile réelle, contrôlée à la main :**

| Point | Constat |
|---|---|
| Démarrage complet, WSL arrêté au départ | API `ready` en 6 s, images déjà construites |
| PostgreSQL vers Internet | bloqué (témoin : le backend y accède) |
| Mots de passe dans `docker inspect` et les journaux | absents |
| Redémarrage de PostgreSQL | reconnexion automatique |
| PostgreSQL arrêté | API en 503, sans détail technique |
| Backend arrêté | l'interface affiche une erreur, aucun état valide |
| Mémoire | 127 Mo au repos pour les deux conteneurs |

## Non vérifié

- **Intégration continue sur GitHub** : jamais exécutée, faute de dépôt GitHub. Ses étapes ont été rejouées avec succès sur ce PC, à partir d'une extraction neuve, sous Linux ; le fichier est valide selon actionlint. L'analyse de l'historique Git attend le premier commit.
- Stabilité de WSL et Docker sur plusieurs jours.
