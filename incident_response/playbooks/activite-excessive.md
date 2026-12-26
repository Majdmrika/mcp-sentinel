# Activité excessive ou inhabituelle

Règles : MCP-005, MCP-009.

Un agent appelle beaucoup plus que d'habitude, ou différemment.

## Comprendre

1. Dans Splunk, ouvrir **6. Incident Response**, cliquer sur l'incident, puis suivre une session dans **4. SOC Investigation**.
2. Comparer avec ses heures précédentes dans **3. MCP Activity Monitoring**.
3. Chercher la cause : tâche nouvelle, boucle, ou parcours méthodique des ressources.

## Contenir

- Le quota refuse déjà les appels en trop. Arrêter l'agent si l'attaque continue. Ses jetons cessent aussitôt de fonctionner :

  ```powershell
  wsl -d Ubuntu-24.04 -- docker compose run --rm admin revoke-tokens AGENT --by VOTRE_NOM
  ```

## Clore

- `confirmed` : l'agent parcourait les ressources ou épuisait le service.
- `false_positive` : une tâche légitime. Ajuster son quota si elle doit revenir.
