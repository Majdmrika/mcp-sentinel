# Accès interdit ou élévation de privilèges

Règles : MCP-002, MCP-003, MCP-006, MCP-008, MCP-012, MCP-021.

Un agent demande un outil, un fichier ou une identité auxquels il n'a pas droit.

## Comprendre

1. Dans Splunk, ouvrir **6. Incident Response**, cliquer sur l'incident, puis suivre une session dans **4. SOC Investigation**.
2. Lire le motif des refus : outil interdit, chemin déguisé, utilisateur usurpé, jeton invalide.
3. Chercher un appel **exécuté** au milieu des refus : c'est lui qui compte.

## Contenir

- Arrêter l'agent si l'attaque continue. Ses jetons cessent aussitôt de fonctionner :

  ```powershell
  wsl -d Ubuntu-24.04 -- docker compose run --rm admin revoke-tokens AGENT --by VOTRE_NOM
  ```

- Vérifier que ses droits ne dépassent pas son travail :

  ```powershell
  wsl -d Ubuntu-24.04 -- docker compose run --rm admin review-rights
  ```

## Clore

- `confirmed` : les demandes visaient bien ce qui est interdit.
- `false_positive` : l'agent a besoin de cet accès. Corriger alors ses droits, relire et approuver les règles, puis clore.
