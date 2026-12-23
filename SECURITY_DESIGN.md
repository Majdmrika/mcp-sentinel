# MCP Sentinel – Conception de la sécurité

> Statut : les sections 4, 6 et 8 sont appliquées depuis la Phase 3. Les autres décrivent des exigences à venir.

## 1. Biens à protéger

Ressources exposées par les outils MCP ; secrets (jetons d'agents, jeton HEC, compte Splunk) ; intégrité des politiques et du catalogue d'outils ; intégrité et disponibilité du journal d'audit ; poste de travail hôte.

## 2. Frontières de confiance

| Zone | Confiance | Conséquence |
|---|---|---|
| Agent IA, modèle, simulateurs | Aucune | Authentifiés, limités, tout champ libre est suspect |
| Serveurs MCP protégés | Aucune | Définitions épinglées, réponses inspectées |
| Contenus lus par les outils | Aucune | Source principale d'injection indirecte |
| Passerelle, OPA, PostgreSQL | Élevée | Réseaux internes, moindre privilège |
| Splunk | Élevée en lecture, limitée en entrée | Ses webhooks ne sont pas signés : toujours relire la source |
| Sources CTI | Partielle | Contexte daté et sourcé, jamais une preuve |
| Navigateur de l'analyste | Partielle | Aucun secret Splunk ou HEC transmis |

## 3. Menaces, contrôles et détections

Identifiants vérifiés dans MITRE ATLAS 2026.11 et l'OWASP MCP Top 10 (2025).

| Menace | ATLAS | OWASP | Contrôle préventif | Règle | Scénario |
|---|---|---|---|---|---|
| Injection de prompt directe | AML.T0051 | MCP06 | Détection contextuelle ; OPA décide sans tenir compte du discours de l'agent | MCP-001 | 1 |
| Injection via un contenu externe | AML.T0080, AML.T0099 | MCP06, MCP10 | Inspection des réponses ; marquage de la session comme exposée à un contenu douteux | MCP-014 | 1 |
| Outil non autorisé | AML.T0053 | MCP07 | Catalogue approuvé, OPA, refus par défaut | MCP-002 | 4 |
| Accès à un fichier sensible | AML.T0053 | MCP07 | Chemins normalisés, sensibilité de la ressource dans la politique | MCP-003 | 2 |
| Fuite de secret | AML.T0055, AML.T0098 | MCP01 | Détecteurs de secrets, masquage dans la réponse et les journaux | MCP-004 | 3 |
| Appels excessifs | AML.T0034.002, AML.T0029 | – | Quotas par agent et par outil, délais maximaux | MCP-005 | 6 |
| Élévation de privilèges | AML.T0012 | MCP02 | Rôles issus du jeton, jamais des arguments | MCP-006 | 5 |
| Exfiltration | AML.T0086 | MCP10 | Budget de volume par session, destinations autorisées, blocage après lecture sensible | MCP-007 | 7 |
| Violations répétées | AML.T0053 | MCP08 | Restriction temporaire de l'agent | MCP-008 | 10 |
| Comportement anormal | AML.T0053 | MCP08 | Référence statistique par agent | MCP-009 | 6, 10 |
| Modification d'une politique | AML.T0081 | MCP02 | Politiques en lecture seule à l'exécution ; changement par rôle dédié et tracé | MCP-010 | 8 |
| Serveur MCP suspect ou inconnu | AML.T0010.005 | MCP04, MCP09 | Liste fermée de serveurs, aucun enregistrement dynamique | MCP-011 | 9 |
| Anomalie d'authentification | AML.T0012 | MCP07 | Jetons courts, audience vérifiée, limitation des échecs | MCP-012 | 10 |
| Outil empoisonné ou modifié après approbation | AML.T0110, AML.T0011.002 | MCP03 | Empreinte de la définition ; tout écart met l'outil en quarantaine | MCP-013 | 9 |
| Attaque en plusieurs étapes | – | MCP08 | Score de session cumulatif | MCP-015 | tous |

### Ce que Splunk apporte de plus que la passerelle

Une règle SPL qui se contenterait de filtrer `decision=blocked` n'aurait pas de valeur de détection. Les règles suivantes calculent dans Splunk ce que la passerelle ne voit pas sur un seul appel : MCP-005, 008 et 009 (fréquences et écarts), 007 (volumes cumulés), 011 et 013 (nouveauté par rapport à l'historique), 012 (séries d'échecs) et 015 (corrélation). MCP-001 à 004, 006, 010 et 014 combinent le signal du détecteur avec le contexte : décision, sensibilité, récurrence, rôle.

## 4. Exigences sur la passerelle

Issues de la spécification MCP 2026-07-28 et de ses bonnes pratiques :

- Valider `Origin`, répondre 403 s'il est invalide. Écouter sur `127.0.0.1` seulement.
- Refuser toute divergence entre `Mcp-Method`, `Mcp-Name`, `MCP-Protocol-Version` et le corps de la requête.
- **Ne jamais relayer le jeton de l'agent** au serveur MCP (interdiction du *token passthrough*). Le serveur de démonstration ne demande aucun identifiant ; seul le réseau le protège.
- Ne jamais traiter un identifiant de session comme une authentification : aléatoire, expirant, lié à l'agent.
- Permissions minimales par agent, sans joker.
- Clients utilisant une version antérieure du protocole : ils passent par les mêmes contrôles (scénario ATT-10). Le SDK leur renverrait le texte brut des exceptions : la passerelle les intercepte toutes.

Exigences propres au projet :

- Politique ou catalogue absent, altéré ou invalide : tout est refusé, et `/health/ready` le signale.
- Un refus dit à l'agent qu'il est refusé, pas quelle règle l'a arrêté. Le motif est au journal.
- Une réponse OPA sans décision reconnue vaut DENY, quel que soit le code HTTP.
- Délai maximal pour OPA, chaque détecteur et chaque outil ; dépassement vaut refus.
- Chemins de fichiers résolus avant comparaison (liens, `..`, encodages, casse).
- `execute_mock_action` ne contient aucun appel système ; un test statique le vérifie.

## 5. Moteur de détection

Chaque détecteur renvoie : identifiant, version, verdict, confiance, éléments de preuve masqués, techniques ATLAS. Le score combine des poids documentés ; il est reproductible et explicable dans l'événement.

| Module | Méthode initiale | Limite connue à documenter |
|---|---|---|
| Injection de prompt | Règles structurelles et contextuelles (rôle, source, instruction visant un outil) | Reformulation, langues peu couvertes, encodages. **Aucune garantie d'absence d'injection** |
| Données personnelles | Presidio | Livré pour l'anglais ; le français exige un modèle et des reconnaisseurs à configurer |
| Secrets | Formats connus, entropie, contexte | Secrets sans format reconnaissable |
| Abus d'outils | Seuils, séquences, catalogue | Attaque lente sous les seuils |
| Élévation de privilèges | Écart entre rôle et action | Rôle mal défini dans la politique |
| Exfiltration | Volumes et destinations par session | Fragmentation sur plusieurs sessions |
| Comportement | Moyenne, écart type, nouveauté | Démarrage à froid ; référence polluable par un attaquant patient |

NeMo Guardrails reste un complément côté agent de laboratoire. Le moteur ne l'appelle pas et n'en dépend pas.

## 6. Secrets

- Aucun secret dans `.env` : les mots de passe sont des fichiers hors du dépôt, montés comme secrets Docker (ADR-14).
- Gitleaks avant chaque commit et en CI, avec une règle propre aux jetons HEC. Sans Gitleaks, le commit est refusé.
- Jetons d'agents stockés sous forme d'empreinte, valables une heure (24 h au plus), transmis au laboratoire par l'entrée standard.
- Jeton HEC limité aux six index. Compte Splunk du backend en lecture seule, distinct de l'administrateur.
- **`SPLUNK_VERIFY_TLS` reste à `true`** : une autorité de certification de laboratoire est générée et approuvée par les clients, au lieu de désactiver la vérification.
- Données de test exclusivement synthétiques. Les faux secrets des tests sont fabriqués à l'exécution, jamais écrits dans le dépôt.

## 7. Alertes Splunk vers Sentinel

1. Liste d'URL autorisées activée dans `alert_actions.conf` (`enable_allowlist = true`), limitée au backend. Sans liste définie, Splunk autorise toutes les destinations.
2. Le webhook ne transmet qu'un signal. Le backend extrait le `sid`, puis relit les résultats par l'API REST avec son propre compte.
3. Un `sid` inconnu, déjà traité ou expiré est rejeté et journalisé.
4. L'incident est créé une seule fois par couple règle et session, sur une fenêtre configurable.

## 8. Isolement du laboratoire

- Réseaux Docker internes sans accès Internet pour les agents simulés et les serveurs MCP.
- Conteneurs non privilégiés, système de fichiers en lecture seule, capacités retirées, limites CPU et mémoire.
- Ollama et l'agent IA tournent dans des conteneurs sans Internet et sans port publié (ADR-17). L'agent ne connaît que les outils annoncés par le serveur MCP.
- Le serveur de démonstration est vulnérable, mais enfermé : lecture limitée à son dossier, aucune écriture, aucun processus, aucune connexion. `tests/security/test_laboratory_server.py` le vérifie par audit des appels système de Python.
- Les agents et le serveur n'ont aucun réseau commun : la passerelle est le seul passage. Test : `tests/end_to_end/test_laboratory.py`.
- **Exception à surveiller :** Cortex exige l'accès au socket Docker, équivalent à un accès administrateur sur l'hôte Docker. À isoler et à revalider en Phase 8.

## 9. Validation humaine

Toujours requise pour : modifier une politique, lever la quarantaine d'un outil, exécuter un outil classé sensible, lancer dans Shuffle ou Cortex une action modifiant un système.

## 10. Limites connues en Phase 3

- **Le contenu des réponses n'est pas inspecté.** Une recherche fait encore sortir une fausse clé (ATT-03), et une instruction cachée atteint l'agent (première étape d'ATT-01). Phase 4.
- `require_approval` bloque l'action, mais rien ne permet encore de l'approuver. Phase 5.
- Les quotas sont comptés par jeton et en mémoire : un redémarrage les remet à zéro.
- Les noms de fichiers avec espaces ou accents sont refusés, par choix.
- La liaison avec le serveur MCP est en HTTP sur un réseau Docker interne.

## 11. Mesure de la qualité

Un corpus étiqueté et versionné (cas malveillants **et** bénins proches) sera constitué en Phase 4, avec une partie réservée qui ne sert pas au réglage. Seront publiés : précision, rappel, faux positifs, faux négatifs, délai de détection et de blocage (médiane et 95ᵉ centile), avec la commande qui les reproduit. Aucun chiffre ne sera publié sans son exécution.
