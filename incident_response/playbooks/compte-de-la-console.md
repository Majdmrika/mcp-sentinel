# Compte de la console visé ou mal utilisé

Règles : MCP-016, MCP-017, MCP-020.

Quelqu'un essaie des mots de passe, tente un geste que son rôle interdit, ou approuve des actions sans les lire.

## Comprendre

1. Dans la console, page **Événements**, chercher les connexions et les gestes refusés du compte nommé par l'alerte.
2. Une connexion réussie après des échecs est le point grave : demander à la personne, par un autre moyen que la console, si c'était elle.
3. Pour une demande venue d'une autre page web, relever l'adresse de cette page. La console a déjà refusé la demande.
4. Pour des approbations trop rapides, relire chaque action accordée dans la page **Événements**.

## Contenir

- Fermer les sessions du compte et empêcher toute connexion :

  ```powershell
  wsl -d Ubuntu-24.04 -- docker compose run --rm admin users disable COMPTE --by VOTRE_NOM
  ```

- Lui donner un nouveau mot de passe une fois la personne jointe :

  ```powershell
  wsl -d Ubuntu-24.04 -- docker compose run --rm admin users reset COMPTE --by VOTRE_NOM
  ```

- Si une action a été approuvée à tort, arrêter l'agent concerné :

  ```powershell
  wsl -d Ubuntu-24.04 -- docker compose run --rm admin revoke-tokens AGENT --by VOTRE_NOM
  ```

## Clore

- `confirmed` : la personne n'est pas à l'origine de ces gestes, ou elle a approuvé sans lire.
- `false_positive` : mot de passe oublié, ou série d'approbations attendue et relue.
