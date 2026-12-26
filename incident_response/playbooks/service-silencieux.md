# Service silencieux

Règles : MCP-019.

Un service n'écrit plus dans le journal. C'est une panne, ou quelqu'un qui coupe la surveillance avant d'agir.

## Comprendre

1. Lire l'état des services : `wsl -d Ubuntu-24.04 -- docker compose ps`
2. Si un seul service s'est tu, lire son journal. Si tous se sont tus, regarder d'abord la base et l'envoi vers Splunk :

   ```powershell
   wsl -d Ubuntu-24.04 -- docker compose run --rm admin delivery-status
   ```

3. Un arrêt voulu du PC ou de la pile laisse la même trace. Comparer l'heure du dernier battement à ce qui était prévu.

## Contenir

- Relancer la pile comme l'indique le [README](../../README.md). Les événements en attente partent alors vers Splunk, et les règles les relisent.
- La passerelle refuse les appels qu'elle ne peut pas journaliser : une base arrêtée n'ouvre donc aucun accès.

## Clore

- `confirmed` : l'arrêt n'était pas voulu. Chercher dans Splunk ce qui s'est passé juste avant le silence.
- `false_positive` : arrêt prévu.
