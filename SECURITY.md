# Consignes de sécurité

Les menaces et les contrôles du produit sont dans [SECURITY_DESIGN.md](SECURITY_DESIGN.md). Ce document couvre le travail sur le dépôt.

## Secrets

- Aucun mot de passe ni jeton dans le code, `.env`, les tests ou la documentation.
- `scripts/setup-dev.sh` génère les mots de passe dans `~/.config/mcp-sentinel/secrets` (Ubuntu), lisibles par le seul compte propriétaire.
- Un test qui a besoin d'un faux secret le fabrique à l'exécution.
- Ne pas contourner le contrôle avant commit (`--no-verify`). S'il se déclenche à tort, corriger `.gitleaks.toml`.
- Secret publié par erreur : le révoquer d'abord, nettoyer l'historique ensuite.

## Conteneurs

`tests/security/test_compose.py` refuse tout service qui publie un port ailleurs que sur `127.0.0.1`, garde des privilèges Linux, monte le socket Docker, utilise une image non épinglée ou reçoit un mot de passe par variable d'environnement. Une exception doit être justifiée dans ce fichier et dans `SECURITY_DESIGN.md`.

Appartenir au groupe `docker` équivaut à être root dans Ubuntu. Le compte `sentinel` ne doit donc servir qu'à ce projet.

## Dépendances

- Versions exactes et empreintes. Après un changement : `scripts/lock.sh`, ou `npm install` dans `frontend/`.
- Aucune version publiée depuis moins de 7 jours.
- Les scripts d'installation npm sont désactivés.

## Signaler une faille

Passer par le signalement privé de GitHub : onglet **Security**, **Report a vulnerability**. Décrire la version, les étapes et l'effet, sans joindre de vrai secret.

Si ce bouton manque, ouvrir un ticket qui demande un contact, sans donner aucun détail de la faille.
