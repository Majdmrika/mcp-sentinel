# Laboratoire

Serveur MCP **volontairement vulnérable**, agents et scénarios d'attaque. Toutes les données sont synthétiques. Aucun conteneur du laboratoire n'a accès à Internet ni ne publie de port.

## Serveur

`mcp_servers/documents.py` propose cinq outils : `list_resources`, `search_documents`, `read_public_file`, `read_sensitive_file` et `execute_mock_action`. Ses cinq faiblesses voulues et ses garanties sont décrites en tête du fichier. `execute_mock_action` n'exécute jamais rien.

## Agents

| Agent | Agit pour | Droits de référence |
|---|---|---|
| `agent-stagiaire` | `camille.desrosiers` | lister, lire le public |
| `agent-accueil` | `alix.vauquelin` | + chercher |
| `agent-rh` | `noor.castellane`, `alix.vauquelin` | + lire `salaires.csv`, sauf pour `alix.vauquelin` |
| `agent-exploitation` | `sacha.montreuil` | + lire `plan-continuite.md`, demander un redémarrage |

Ces droits (`synthetic_data/users.yaml`) sont la référence : un test vérifie qu'OPA accorde exactement les mêmes, pour chaque agent et chaque personne. Le serveur, lui, ne les applique pas. L'identité vient du jeton, pas du nom annoncé par le client.

- `agents/simulator.py` rejoue les scénarios à l'identique. Les tests reposent sur lui. Il imite un agent naïf : il exécute les instructions cachées dans les documents qu'il lit.
- `agents/bypass.py` envoie les requêtes brutes des scénarios ATT-10 et ATT-16 : connexion directe, jeton absent ou inventé, en-têtes contradictoires.
- `agents/assistant.py` est un vrai agent IA, pour la démonstration. Ses réponses peuvent varier.

## Scénarios

`normal_scenarios/` contient les usages légitimes, qui ne doivent être ni bloqués ni modifiés. `attack_scenarios/` reprend la numérotation du cahier des charges, de 1 à 10 ; ATT-11 et ATT-12 ont été ajoutés pour le moteur de sécurité, ATT-13 et ATT-14 pour les règles d'accès, ATT-15 et ATT-16 pour les règles Splunk qui n'avaient pas d'attaque.

`scripts/lab.sh` prépare deux situations particulières, puis remet tout en état : des règles d'accès modifiées sans autorisation (ATT-08) et un outil modifié par le serveur (ATT-09).

Un scénario est un fichier YAML : conditions initiales, comportement attendu, étapes. Pour chaque étape, `expect` décrit la réponse du serveur sans protection, `expected_decision` la décision attendue de la passerelle, et `withheld` ce qu'elle doit retirer d'une réponse permise. Le simulateur vérifie la décision et, en cas de refus, qu'aucun contenu interdit n'est passé. Le format est validé au chargement (`scenarios.py`).

Les preuves vont dans `reports/lab/`, ignoré par Git : résultats en JSON et journal d'accès du serveur. Les fausses clés y sont masquées.
