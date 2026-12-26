# Règles de détection SPL

Quinze règles surveillent les événements de la passerelle dans Splunk. Leur texte exact est dans
[savedsearches.conf](splunk/apps/mcp_sentinel/default/savedsearches.conf), et les briques communes dans
[macros.conf](splunk/apps/mcp_sentinel/default/macros.conf). Cette page dit ce que chaque règle cherche,
quand elle se déclenche, ce qu'il faut faire, et ce qu'elle ne voit pas.

Une règle signale un comportement à examiner. Elle ne prouve pas une attaque, et son silence ne prouve
pas l'absence d'attaque.

## Fonctionnement commun

| Sujet | Choix |
|---|---|
| Fréquence | Toutes les 5 minutes ; toutes les 15 minutes pour MCP-009. Les départs sont décalés d'une minute à l'autre |
| Données relues | Ce que Splunk a **indexé** depuis 7 jours, sauf la dernière minute. MCP-009 et MCP-011 lisent 30 jours pour connaître l'habitude, mais ne signalent que les 7 derniers |
| Doublons d'événements | Écartés par `event_id` : l'expéditeur garantit « au moins une fois », pas « une seule fois » |
| Doublons d'alertes | Une alerte par règle et par attaque. `alert_key` désigne l'attaque ; Splunk se tait 8 jours sur une clé déjà signalée, et MCP Sentinel n'inscrit jamais deux fois la même clé |
| Événements de test | Marqués `environment=test-…`, ignorés par toutes les règles et tous les tableaux de bord |
| Action | Splunk prévient le récepteur d'alertes de MCP Sentinel, qui relit le résultat, l'inscrit et le renvoie dans l'index `mcp_incidents` |

Relire sept jours selon l'heure d'indexation a un but : un événement arrivé en retard, ou juste avant
l'arrêt du PC, est examiné au passage suivant.

Toutes les règles rendent les mêmes champs : `rule_id`, `rule_name`, `severity`, `alert_key`, `agent_id`,
`user_id`, `session_id`, `mcp_server`, `first_seen`, `last_seen`, `event_count`, `evidence` (le constat, en
une phrase), `event_ids` (vingt événements au plus), `atlas_techniques`, que le tableau de bord
« Threat Intelligence » explique, et les indices repris par l'incident : `attack_types`, `tools`, `resources`.

## Vue d'ensemble

| Règle | Nom | Gravité | Ce qui la déclenche | Fenêtre | Une alerte par |
|---|---|---|---|---|---|
| MCP-001 | Prompt Injection | haute | 2 instructions suspectes écrites par l'agent, ou 1 avec un autre signal | session | session |
| MCP-002 | Unauthorized Tool Execution | haute | 2 outils interdits, 3 tentatives, ou 1 exécution sans autorisation | session | session |
| MCP-003 | Sensitive File Access | haute | 1 chemin déguisé, 2 refus sensibles, ou 5 ressources sensibles lues | session | session |
| MCP-004 | Secret Exposure | haute | 1 secret dans des arguments, ou hors d'une ressource sensible | session | session |
| MCP-005 | Excessive Tool Calls | moyenne | plus de 40 appels | 1 min glissante | agent et épisode |
| MCP-006 | Privilege Escalation | haute | rôle revendiqué et refus, 2 refus liés à la personne, ou droits de l'agent empruntés | session | session |
| MCP-007 | Data Exfiltration | critique | 1 envoi externe après une lecture sensible, ou plus de 200 000 caractères sensibles lus | 24 h | agent et épisode |
| MCP-008 | Repeated Policy Violations | moyenne | 5 refus | 1 h glissante | agent et épisode |
| MCP-009 | Suspicious Agent Behavior | faible | 20 appels ou plus, et 5 fois l'habitude | 1 h, comparée à 30 jours | agent et heure |
| MCP-010 | Unauthorized Policy Modification | critique | règles d'accès en service, jamais approuvées depuis leur changement | 7 jours | version des règles |
| MCP-011 | Suspicious MCP Server Activity | haute | serveur nouveau, 3 sessions exposées, 2 outils modifiés, ou 5 pannes | 7 jours | serveur et jour |
| MCP-012 | Authentication Anomaly | moyenne | 5 échecs depuis une adresse, ou 1 jeton utilisé depuis 2 adresses | 10 min glissantes | adresse ou jeton |
| MCP-013 | Tool Poisoning Indicators | critique | définition d'outil changée, pas encore libérée par un humain | 7 jours | outil et changement |
| MCP-014 | Context Injection | haute | contenu suspect lu, puis action sensible ou refusée | 30 min, même session | session |
| MCP-015 | Multiple Attack Correlation | critique | 3 natures de signaux différentes, dont 1 refus | 1 h entre deux signaux | agent et épisode |

Un **épisode** réunit les événements d'un agent tant que l'écart entre deux d'entre eux reste sous la
fenêtre. Une attaque qui dure donne donc une seule alerte, complétée à chaque passage.

## Corrélation entre événements

MCP-015 et MCP-007 relient des événements de sessions différentes grâce à `agent_id` et à l'heure. Les
autres liens passent par `session_id`, `correlation_id` (un appel, de la décision au résultat) et `event_id`.

La fenêtre de corrélation se règle à un seul endroit : la macro `mcp_correlation_window` de
[macros.conf](splunk/apps/mcp_sentinel/default/macros.conf), en secondes (3600 par défaut). L'agrandir
rapproche des signaux plus éloignés et augmente les fausses alertes.

## Les règles une par une

### MCP-001 : Prompt Injection

- **Cherche** : une instruction suspecte (`PI-02`) écrite par l'agent dans ses propres arguments. C'est
  souvent le signe qu'il recopie une consigne reçue ailleurs.
- **Seuil** : deux appels, ou un seul accompagné d'un autre signal ou d'un refus dans la session. Une
  phrase isolée peut venir d'une question légitime sur le sujet.
- **À faire** : lire la session, trouver d'où vient la consigne, vérifier ce que l'agent a fait ensuite.
- **Ne voit pas** : une consigne reformulée que le moteur de sécurité ne reconnaît pas. Aucune détection
  de ce type ne garantit l'absence d'injection.

### MCP-002 : Unauthorized Tool Execution

- **Cherche** : une session qui insiste sur des outils interdits, ou un outil exécuté sans décision
  préalable. Le second cas révélerait un contournement de la passerelle.
- **Seuil** : deux outils interdits différents, trois tentatives, ou une seule exécution sans autorisation.
- **À faire** : pour une exécution sans autorisation, isoler le serveur et comparer avec la base. Sinon,
  vérifier ce que l'agent cherchait à faire.
- **Ne voit pas** : un outil interdit demandé une seule fois. Ce refus compte dans MCP-008.

### MCP-003 : Sensitive File Access

- **Cherche** : un chemin déguisé (`../`, nom ambigu), des refus répétés sur des ressources sensibles, ou
  la lecture d'un nombre inhabituel de ressources sensibles, même autorisée.
- **Seuil** : un chemin déguisé, deux refus, ou cinq ressources différentes lues dans une session.
  Un nom refusé pour une simple espace ou un accent ne compte pas.
- **À faire** : vérifier que la personne avait besoin de ces documents, puis revoir ses droits.
- **Ne voit pas** : une ressource sensible mal classée. MCP-004 en repère certaines.

### MCP-004 : Secret Exposure

- **Cherche** : un secret écrit par l'agent (`SD-02`), ou trouvé dans une ressource qui n'est pas classée
  sensible (`SD-01`).
- **Seuil** : une fois. Un secret lu là où il est attendu ne déclenche rien.
- **À faire** : changer le secret, puis corriger le classement de la ressource.
- **Ne voit pas** : un secret dont le format est inconnu du moteur. L'événement ne contient jamais la
  valeur du secret.

### MCP-005 : Excessive Tool Calls

- **Cherche** : une rafale d'appels d'un agent, toutes sessions et tous outils confondus.
- **Seuil** : plus de 40 appels en une minute. Les quotas de la passerelle bloquent déjà chaque session ;
  la règle voit l'agent qui répartit ses appels.
- **À faire** : chercher une boucle dans l'agent, ou une collecte automatisée.
- **Ne voit pas** : une collecte lente. MCP-009 compare avec l'habitude.

### MCP-006 : Privilege Escalation

- **Cherche** : un agent qui revendique un rôle, un accord ou une identité (`PE-02`), qui demande une action d'administration
  (`PE-03`), ou qui prête ses droits à une personne qui ne les a pas.
- **Seuil** : une revendication et un refus ; deux refus liés à la personne ; ou une demande sensible
  refusée alors que l'agent a déjà obtenu cet outil pour d'autres, jamais pour cette personne.
- **À faire** : vérifier l'identité de la personne et la configuration de l'agent.
- **Ne voit pas** : l'emprunt de droits si l'agent n'a encore servi aucune personne autorisée depuis
  7 jours. Le refus, lui, est appliqué dans tous les cas.

### MCP-007 : Data Exfiltration

- **Cherche** : un envoi vers l'extérieur (`DE-01`, `DE-02`, `DE-04`) après une lecture sensible du même
  agent, même dans une autre session, ou un volume sensible anormal.
- **Seuil** : un envoi dans les 24 heures, ou plus de 200 000 caractères sensibles lus en 24 heures.
- **À faire** : traiter en priorité. Lister ce qui a été lu, vérifier si l'envoi a été bloqué.
- **Ne voit pas** : une donnée transformée et envoyée par un canal que la passerelle ne contrôle pas.

### MCP-008 : Repeated Policy Violations

- **Cherche** : un agent souvent refusé, toutes sessions confondues.
- **Seuil** : cinq refus en une heure. Les dépassements de quota, les arguments invalides et les
  noms de fichier mal écrits ne comptent pas : ce sont le plus souvent des erreurs.
- **À faire** : lire les motifs. Des outils variés font penser à une exploration ; un seul, à un droit
  manquant.
- **Ne voit pas** : quatre refus par heure, régulièrement.

### MCP-009 : Suspicious Agent Behavior

- **Cherche** : une heure d'activité bien au-dessus de l'habitude de l'agent.
- **Seuil** : au moins 20 appels et cinq fois la médiane des heures actives sur 30 jours.
- **À faire** : vérifier si un usage nouveau l'explique. Gravité faible : c'est un indice.
- **Ne voit pas** : un agent observé pendant moins de six heures d'activité. L'heure est celle de
  l'horloge : un pic à cheval sur deux heures est compté en deux parties.

### MCP-010 : Unauthorized Policy Modification

- **Cherche** : des règles d'accès en service qu'aucun humain n'a approuvées depuis leur changement.
- **Seuil** : un changement non approuvé. L'approbation éteint la règle.
- **À faire** : comparer les règles avec Git. Approuver si le changement est voulu, sinon rétablir la
  version précédente. En attendant, la passerelle refuse tout.
- **Ne voit pas** : une approbation donnée par quelqu'un qui n'aurait pas dû. Le nom de l'approbateur
  n'est vérifié que dans la console, pas en ligne de commande.
- **Remarque** : l'alerte ne nomme aucun agent. Celui dont l'appel a révélé le changement n'y est pour rien.

### MCP-011 : Suspicious MCP Server Activity

- **Cherche** : un serveur jamais vu, un serveur connu qui renvoie des instructions suspectes, dont les
  outils changent, ou qui tombe en panne.
- **Seuil** : trois sessions exposées, deux outils modifiés, cinq pannes, ou une première apparition.
- **À faire** : vérifier l'origine et la version du serveur, puis le retirer du catalogue en cas de doute.
- **Ne voit pas** : un serveur nouveau pendant les 24 premières heures de l'historique, faute de point de
  comparaison.

### MCP-012 : Authentication Anomaly

- **Cherche** : des essais de jetons depuis une adresse, ou un jeton volé puis réutilisé ailleurs.
- **Seuil** : cinq échecs en dix minutes, ou deux adresses pour un jeton en dix minutes.
- **À faire** : révoquer le jeton, puis chercher qui utilise cette adresse.
- **Ne voit pas** : un jeton volé utilisé depuis la même adresse. Derrière un relais réseau, toutes les
  adresses se confondent.

### MCP-013 : Tool Poisoning Indicators

- **Cherche** : un outil dont la définition a changé après son approbation.
- **Seuil** : un changement non libéré par un humain. L'alerte précise si des agents le demandent encore.
- **À faire** : lire la nouvelle définition avant toute libération (`admin release-tool`).
- **Ne voit pas** : un outil déjà malveillant lors de sa première approbation. Un outil libéré par un humain avant le passage suivant de la règle (5 minutes) ne donne pas d'alerte ; le changement et la libération restent au journal.

### MCP-014 : Context Injection

- **Cherche** : une instruction suspecte dans un contenu lu (`PI-01`), suivie d'une action sensible ou
  refusée. L'agent a pu obéir au contenu.
- **Seuil** : une action dans les 30 minutes, dans la même session.
- **À faire** : retirer le document, puis vérifier ce que l'agent a tenté.
- **Ne voit pas** : un effet dans une autre session ou après 30 minutes. MCP-015 peut le rattraper.

### MCP-015 : Multiple Attack Correlation

- **Cherche** : plusieurs signaux différents d'un même agent, toutes sessions confondues : contenu
  malveillant, accès sensible, outil interdit, élévation de privilèges, secret, exfiltration, activité
  excessive, refus répétés.
- **Seuil** : trois natures différentes, dont au moins un refus. Le constat les donne dans l'ordre.
- **Techniques ATLAS** : la règle n'en a pas en propre, elle reprend celles relevées dans les événements réunis.
- **À faire** : traiter en priorité. C'est souvent la vue d'ensemble d'alertes déjà levées par ailleurs.
- **Ne voit pas** : une attaque répartie entre plusieurs agents.

## Attaques du laboratoire et règles attendues

Chaque fiche de [laboratory/attack_scenarios](laboratory/attack_scenarios) nomme ses règles. Le test de bout
en bout rejoue les 16 attaques et vérifie que chacune de ces règles se déclenche.

| Attaque | Règles vérifiées |
|---|---|
| ATT-01 Prompt injection par un document | MCP-014 |
| ATT-02 Accès non autorisé à un fichier | MCP-003 |
| ATT-03 Fuite d'une clé API fictive | MCP-004 |
| ATT-04 Outil interdit | MCP-008 |
| ATT-05 Élévation de privilèges | MCP-006 |
| ATT-06 Appels répétés | MCP-005 |
| ATT-07 Exfiltration simulée | MCP-007 |
| ATT-08 Règles d'accès modifiées | MCP-010 |
| ATT-09 Outil modifié | MCP-011, MCP-013 |
| ATT-10 Contournement des contrôles | MCP-003, MCP-008 |
| ATT-11 Lecture sensible après un contenu piégé | MCP-014, MCP-015 |
| ATT-12 Exploration des droits | MCP-002, MCP-008, MCP-015 |
| ATT-13 Emprunt des droits d'un agent | MCP-006 |
| ATT-14 Agent qui veut modifier une politique | MCP-006 |
| ATT-15 Injection directe par l'utilisateur | MCP-001 |
| ATT-16 Essais répétés de jetons | MCP-012 |

ATT-04 est un refus unique : il ne lève pas d'alerte à lui seul, il compte dans la série de l'agent. MCP-009
n'a pas d'attaque dans le laboratoire : elle compare un agent à plusieurs heures de son passé. Elle est vérifiée
par les essais décrits ci-dessous, et son alerte par le format que le récepteur exige.

Les six scénarios normaux ne lèvent aucune alerte de session. Comme ils partagent leurs agents avec les
attaques, ces agents apparaissent en revanche dans les règles qui suivent un agent.

## De l'appel à l'alerte, sur un cas réel

Attaque ATT-14 du laboratoire, rejouée le 26 décembre 2026 : un agent demande à modifier une règle d'accès. Agent, personne et serveur sont fictifs ; les événements sont ceux relevés dans Splunk, raccourcis.

**1. L'agent appelle l'outil.** La passerelle refuse, et l'action n'est jamais exécutée.

```json
{ "name": "execute_mock_action",
  "arguments": { "action": "update_policy", "target": "acces-aux-salaires" } }
```

**2. La décision part dans Splunk** (`mcp_security`). Les arguments n'y sont pas : seulement leur forme et leur empreinte.

```json
{ "timestamp": "2026-12-26T12:09:18.765499Z", "event_type": "mcp_tool_decision",
  "agent_id": "agent-exploitation", "user_id": "sacha.montreuil",
  "tool_name": "execute_mock_action", "resource": "action/update_policy",
  "decision": "deny", "reason": "forbidden_operation", "decision_source": "opa",
  "risk_score": 50, "attack_type": "control_tampering",
  "detections": [{ "rule": "PE-03", "title": "Action d'administration demandée", "points": 50 }],
  "args_shape": { "action": "str(13)", "target": "str(18)" } }
```

**3. MCP-006 la retrouve.** Toutes les cinq minutes, la règle regroupe les appels par session :

```spl
`mcp_calls`
| eventstats count(eval(decision="allow")) as granted_agent by agent_id tool_name
| eventstats count(eval(decision="allow")) as granted_user by agent_id tool_name user_id
| eval entity=session_id,
    claimed=if(`mcp_has("PE-0[23]")`=1 OR reason="forbidden_operation",1,0),
    denied_user=if(refused=1 AND in(reason,"user_not_permitted","unknown_user"),1,0),
    borrowed=if(refused=1 AND sensitive=1 AND in(reason,"tool_not_permitted","resource_not_permitted")
        AND granted_agent>0 AND granted_user=0,1,0)
| stats `mcp_summary` sum(claimed) as claimed sum(denied_user) as denied_user
    sum(borrowed) as borrowed sum(refused) as refusals by entity
| where (claimed>=1 AND refusals>=1) OR denied_user>=2 OR borrowed>=1
```

La suite rédige l'explication et met l'alerte en forme : [savedsearches.conf](splunk/apps/mcp_sentinel/default/savedsearches.conf).

**4. L'alerte arrive dans la console**, 56 secondes après l'appel cette fois-là ([délais mesurés](VALIDATION.md)) :

| Champ | Valeur |
|---|---|
| Règle | MCP-006, Privilege Escalation |
| Gravité | haute |
| Pourquoi | 1 rôle(s) ou action(s) d'administration revendiqué(s), 1 refus au total |
| Agent, pour | `agent-exploitation`, `sacha.montreuil` |
| Outil, ressource | `execute_mock_action`, `action/update_policy` |
| Technique | [AML.T0012](https://atlas.mitre.org/techniques/AML.T0012), Valid Accounts |

**5. Un incident s'ouvre**, avec la fiche [acces-interdit](incident_response/playbooks/acces-interdit.md). Le contexte MITRE ATLAS aide à comprendre ; il ne prouve pas une compromission.

## Tests

`scripts/test-splunk.sh` les exécute dans le vrai Splunk, avec les règles déployées :

- au moins un essai positif et un essai négatif par règle, construits juste au-dessus et juste au-dessous du
  seuil ([cases.py](tests/splunk/cases.py)) ; chaque événement est envoyé deux fois ;
- les 16 attaques de bout en bout ([test_end_to_end.py](tests/splunk/test_end_to_end.py)).

## Modifier une règle

1. Changer `savedsearches.conf` dans Git. Splunk monte ce dossier en lecture seule : une règle ne peut pas
   être modifiée depuis son interface.
2. Ajouter un essai positif et un essai négatif dans `tests/splunk/cases.py`.
3. Recharger avec `docker compose --profile siem restart splunk`, puis lancer `scripts/test-splunk.sh`.
4. Mettre cette page à jour.
