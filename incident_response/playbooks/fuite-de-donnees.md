# Fuite de données ou de secret

Règles : MCP-004, MCP-007.

Un secret est apparu dans une réponse, ou des données ont été envoyées hors de l'entreprise.

## Comprendre

1. Dans Splunk, ouvrir **6. Incident Response**, cliquer sur l'incident, puis suivre une session dans **4. SOC Investigation**.
2. Savoir ce qui est sorti : l'événement donne la nature du secret et la ressource, jamais sa valeur.
3. Regarder si l'envoi a été **refusé** ou **exécuté**.

## Contenir

- Arrêter l'agent si l'attaque continue. Ses jetons cessent aussitôt de fonctionner :

  ```powershell
  wsl -d Ubuntu-24.04 -- docker compose run --rm admin revoke-tokens AGENT --by VOTRE_NOM
  ```

- Remplacer le secret exposé, même masqué dans la réponse : le fichier d'origine le contient encore.
- Retirer le secret de ce fichier.

## Clore

- `confirmed` : une donnée est sortie, ou une tentative réelle a été bloquée. Dire lequel des deux.
- `false_positive` : la valeur n'est pas un secret, ou le destinataire est interne.
