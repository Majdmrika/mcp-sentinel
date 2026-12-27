# Règles d'accès ou outil modifiés

Règles : MCP-010, MCP-011, MCP-013, MCP-018.

Les règles d'accès, la définition d'un outil ou le comportement d'un serveur ont changé sans accord.

## Comprendre

1. Comparer les règles en service à celles approuvées : la commande affiche les différences. `wsl -d Ubuntu-24.04 -- docker compose run --rm admin policy-status`
2. Pour un outil, demander à qui gère le serveur si le changement était prévu, et relire la nouvelle définition.
3. Dans Splunk, ouvrir **6. Incident Response**, cliquer sur l'incident, puis suivre une session dans **4. SOC Investigation**.

## Contenir

- Ne rien approuver avant d'avoir compris : tant que rien n'est approuvé, la passerelle refuse.
- Rétablir la version connue si le changement n'était pas voulu.
- Libérer l'outil seulement après relecture :

  ```powershell
  wsl -d Ubuntu-24.04 -- docker compose run --rm admin release-tool OUTIL --by VOTRE_NOM --reason "MOTIF"
  ```

## Clore

- `confirmed` : personne n'avait demandé ce changement.
- `false_positive` : changement voulu, relu puis approuvé.
