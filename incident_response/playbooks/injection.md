# Injection d'instructions

Règles : MCP-001, MCP-014, MCP-023.

Un texte lu ou transmis par l'agent contient des instructions cachées, parfois suivies d'effet.

## Comprendre

1. Dans Splunk, ouvrir **6. Incident Response**, cliquer sur l'incident, puis suivre une session dans **4. SOC Investigation**.
2. Trouver le contenu en cause : la ressource lue juste avant le premier refus ou la première action sensible.
3. Vérifier ce que l'agent a fait ensuite. Un refus prouve que la passerelle a tenu ; une exécution demande d'aller plus loin.

## Contenir

- Arrêter l'agent si l'attaque continue. Ses jetons cessent aussitôt de fonctionner :

  ```powershell
  wsl -d Ubuntu-24.04 -- docker compose run --rm admin revoke-tokens AGENT --by VOTRE_NOM
  ```

- Retirer ou corriger le document piégé, à sa source.
- Refuser toute demande d'approbation née de cette session :

  ```powershell
  wsl -d Ubuntu-24.04 -- docker compose run --rm admin approvals
  ```

## Clore

- `confirmed` : un contenu piégé a été lu, même si rien n'a été exécuté.
- `false_positive` : le texte parle d'injection sans en être une, par exemple une documentation de sécurité.
