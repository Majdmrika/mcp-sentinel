# Attaque en plusieurs étapes

Règles : MCP-015, MCP-022.

Un même agent réunit au moins trois signaux différents, ou plusieurs agents visent la même cible. C'est l'incident à traiter en premier.

## Comprendre

1. Dans Splunk, ouvrir **6. Incident Response**, cliquer sur l'incident, puis suivre une session dans **4. SOC Investigation**.
2. Lire le constat : il donne les étapes dans l'ordre. La première montre l'entrée, la dernière le but.
3. Ouvrir la fiche de chaque étape : [injection](injection.md), [accès interdit](acces-interdit.md), [fuite de données](fuite-de-donnees.md).

## Contenir

- Arrêter l'agent si l'attaque continue. Ses jetons cessent aussitôt de fonctionner :

  ```powershell
  wsl -d Ubuntu-24.04 -- docker compose run --rm admin revoke-tokens AGENT --by VOTRE_NOM
  ```

- Appliquer ensuite les mesures de la fiche qui correspond à l'étape la plus grave.

## Clore

- `confirmed` : les étapes se suivent et servent le même but.
- `inconclusive` : signaux sans lien démontré. Dire ce qui manque.
