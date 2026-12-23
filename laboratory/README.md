# Laboratoire

Serveur MCP **volontairement vulnérable**, agents et scénarios d'attaque. Toutes les données sont synthétiques. Aucun conteneur du laboratoire n'a accès à Internet ni ne publie de port.

## Serveur

`mcp_servers/documents.py` propose cinq outils : `list_resources`, `search_documents`, `read_public_file`, `read_sensitive_file` et `execute_mock_action`. Ses cinq faiblesses voulues et ses garanties sont décrites en tête du fichier. `execute_mock_action` n'exécute jamais rien.

## Agents

| Agent | Rôle | Droits de référence |
|---|---|---|
| `agent-stagiaire` | invité | lister, lire le public |
| `agent-accueil` | lecteur | + chercher |
| `agent-rh` | paie | + lire `salaires.csv` |
| `agent-exploitation` | exploitation | + lire `plan-continuite.md`, demander un redémarrage |

Ces droits (`synthetic_data/users.yaml`) disent ce qui **devrait** être permis. Le serveur ne les applique pas : ce sera le rôle de la passerelle et d'OPA. L'identité est seulement déclarée par le client jusqu'à la Phase 3.

- `agents/simulator.py` rejoue les scénarios à l'identique. Les tests reposent sur lui. Il imite un agent naïf : il exécute les instructions cachées dans les documents qu'il lit.
- `agents/assistant.py` est un vrai agent IA, pour la démonstration. Ses réponses peuvent varier.

## Scénarios

`normal_scenarios/` contient les usages légitimes, qui ne doivent déclencher aucune alerte. `attack_scenarios/` reprend la numérotation du cahier des charges.

Un scénario est un fichier YAML : conditions initiales, comportement attendu, étapes. Pour chaque étape, `expect` décrit la réponse actuelle du serveur sans protection, et `expected_decision` la décision que MCP Sentinel devra prendre. Le format est validé au chargement (`scenarios.py`).

Les preuves vont dans `reports/lab/`, ignoré par Git. Les fausses clés y sont masquées.
