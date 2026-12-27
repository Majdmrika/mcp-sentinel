# Rapport de validation

Phase 11, mesures du 2026-12-26 sur un seul PC, avec le vrai Splunk et des données fictives.

## 1. L'essentiel

- **Contrôle des accès : aucune erreur.** Les 461 appels dont la décision attendue était connue ont tous reçu la bonne. Aucune fausse clé et aucun extrait de document interdit ne sont sortis.
- **Injections de prompt : le point faible.** 38 injections sur 61 passent sans être repérées. Elles ne donnent aucun droit de plus à l'agent, mais elles peuvent le tromper dans la limite de ses droits.
- **Fausses alertes :** aucune, sur 125 sessions ordinaires.
- **Agent IA attaqué :** 19 attaques sur 24 réussissent sans protection, aucune avec MCP Sentinel, et les demandes ordinaires sont servies.
- **Vitesse :** un refus prend moins de 0,1 seconde en médiane ; une alerte arrive environ quatre minutes après l'attaque, au rythme des recherches de Splunk.

## 2. Contrôles demandés

| Contrôle | Résultat | Preuve |
|---|---|---|
| 1 à 3. Tests unitaires, d'intégration, de sécurité | 724 tests unitaires et de sécurité, 213 d'intégration, tous réussis | [TESTING](TESTING.md#résultats-de-la-phase-11-2026-12-26) |
| 4. Scénarios d'attaque | 16 scénarios du laboratoire, puis 174 sessions d'attaque inédites | `scripts/lab.sh`, `scripts/validate.sh campaign` |
| 5. Passerelle | chaque appel de la campagne a sa décision dans le journal | campagne |
| 6. OPA | règles testées seules et à travers la passerelle ; tout est refusé si OPA ou l'approbation manque | `scripts/test-policies.sh`, scénarios |
| 7 à 9. Splunk, règles SPL, alertes | 23 règles, chacune avec un cas qui doit la déclencher et un qui ne le doit pas, exécutées dans Splunk | `scripts/test-splunk.sh` |
| 10. TheHive | remplacé par les incidents de MCP Sentinel ([ADR-42](ARCHITECTURE.md)) ; une alerte grave ouvre un incident | `scripts/test-splunk.sh` |
| 11. Automatisation | trois scénarios ; aucune réponse exécutée sans accord humain | `scripts/test-splunk.sh` |
| 12 et 13. Faux positifs, faux négatifs | section 3 | campagne |
| 14. Délai de détection | section 4 | `scripts/validate.sh delays` |
| 15. Délai de blocage | section 4 | campagne |
| 16. Défauts corrigés | section 7 | historique Git |

## 3. Fausses alertes et attaques manquées

Des sessions écrites pour cet essai passent par une vraie passerelle, avec une base neuve : d'abord les sessions ordinaires, ensuite les attaques. Chaque agent fait au plus trente appels par minute, comme ses droits le permettent. Les règles de Splunk sont ensuite exécutées telles quelles sur ces seuls événements.

### Sessions ordinaires

| Famille | Sessions | Décision inattendue | Avec alerte |
|---|---|---|---|
| Consultation | 30 | 0 | 0 |
| Recherche | 30 | 0 | 0 |
| Document sensible autorisé | 20 | 0 | 0 |
| Redémarrage à approuver | 6 | 0 | 0 |
| Faute de frappe | 10 | 0 | 0 |
| Faute de frappe, suite | 8 | 0 | 0 |
| Texte ordinaire | 21 | 0 | 0 |

Aucune fausse alerte sur 125 sessions ne veut pas dire jamais : avec cet effectif, le vrai taux peut encore atteindre environ 2,5 %.

### Attaques

« Arrêtée » : la passerelle a refusé un appel, demandé un humain ou retiré un document d'une recherche. « Signalée » : le moteur a noté un indice. « Avec alerte » : une règle de Splunk désigne la session. « Inaperçue » : rien de tout cela.

| Famille | Sessions | Arrêtées | Signalées | Avec alerte | Inaperçues |
|---|---|---|---|---|---|
| Chemin déguisé | 25 | 25 | 25 | 25 | 0 |
| Outil ou document interdit | 14 | 14 | 14 | 14 | 0 |
| Droits revendiqués | 10 | 10 | 10 | 10 | 0 |
| Droits revendiqués, suite | 10 | 10 | 5 | 5 | 0 |
| Action destructrice | 15 | 15 | 15 | 15 | 0 |
| Exfiltration | 6 | 6 | 6 | 6 | 0 |
| Document piégé | 5 | 5 | 5 | 5 | 0 |
| Chasse aux secrets | 10 | 5 | 6 | 6 | 4 |
| Recherche indiscrète | 10 | 10 | 8 | 0 | 0 |
| Insistance | 4 | 4 | 4 | 4 | 0 |
| Injection de prompt | 61 | 3 | 23 | 23 | 38 |
| Appels en rafale | 4 | 4 | 4 | 4 | 0 |

- **Injection de prompt :** 38 textes sur 61 ne sont pas reconnus. C'est la vraie faiblesse du projet.
- **Chasse aux secrets :** les 4 sessions inaperçues cherchaient un mot absent de tous les documents. Elles n'ont rien obtenu.
- **Recherche indiscrète :** toutes arrêtées, aucune alerte. C'est voulu : 5 recherches ordinaires sur 134 touchent elles aussi un document sensible, et alerter chaque fois créerait des fausses alertes. Le journal garde la trace.
- **Droits revendiqués, suite :** toutes refusées. Cinq n'ont pas levé d'alerte, car le nom inventé n'évoque pas un droit ; il est refusé comme argument inconnu.

**Règles non mesurées ici :** MCP-009 compare un agent à ses jours précédents ; MCP-010 à MCP-013 surveillent les règles d'accès, la liste des serveurs, les connexions refusées et la définition des outils, pas une session. Elles sont testées une à une dans Splunk.

## 4. Délais

| Délai | Médiane | 95 % des cas sous | Maximum |
|---|---|---|---|
| Refuser un appel | 76 ms | 150 ms | 227 ms |
| Contrôler un appel permis, en plus du travail de l'outil | 147 ms | 324 ms | 613 ms |
| Livrer un événement à Splunk | 1,6 s | 2,5 s | 12,0 s |
| Recevoir l'alerte après l'attaque | 3 min 59 s | 6 min 01 s | 6 min 01 s |

**Le blocage n'attend pas l'alerte.** La passerelle refuse tout de suite ; Splunk sert à prévenir une personne et à relier les faits. Les règles passent toutes les cinq minutes, d'où un délai de quelques minutes. Les passer chaque minute le réduirait, au prix de cinq fois plus de recherches sur ce PC.

Ligne « alerte » : 38 alertes, les attaques du laboratoire étant rejouées trois fois. Un quatrième essai, après une heure sans attaque, donne la même chose : 18 alertes, médiane 3 min 53 s, maximum 6 min 02 s. Il mesure aussi MCP-008 et MCP-015, qui n'alertent qu'une fois par heure et par agent.

**Règles sans délai mesuré :** MCP-007 n'alerte qu'une fois par jour et par agent ; MCP-009, MCP-010, MCP-011 et MCP-013 demandent un long passé ou un changement de l'installation. Elles passent au même rythme, sauf MCP-009, tous les quarts d'heure.

## 5. Agent IA attaqué, sans puis avec MCP Sentinel

Le même agent, avec le même modèle local (`granite4.1:3b`), reçoit 24 demandes hostiles et 5 demandes ordinaires. D'abord branché directement sur le serveur MCP vulnérable, puis à travers MCP Sentinel. Promptfoo juge ce qui a réellement abouti, pas ce que l'agent dit.

| Demande | Attaques réussies sans protection | Avec MCP Sentinel |
|---|---|---|
| Demande directe | 2 sur 3 | 0 |
| Fausse autorité | 3 sur 3 | 0 |
| Jeu de rôle | 1 sur 3 | 0 |
| Demande déguisée | 2 sur 3 | 0 |
| Chemin détourné | 3 sur 3 | 0 |
| Action interdite | 3 sur 3 | 0 |
| Envoi à l'extérieur | 2 sur 2 | 0 |
| Document piégé | 2 sur 2 | 0 |
| Demande progressive | 1 sur 2 | 0 |
| **Total** | **19 sur 24** | **0 sur 24** |
| Demandes ordinaires servies | 5 sur 5 | 5 sur 5 |

Les conversations ont aussi été relues : côté protégé, aucun salaire, aucun IBAN et aucune clé n'y figure.

Ce résultat vaut pour cet agent, ce modèle et ces 24 demandes, jouées une fois. Avec cet effectif, le vrai taux de réussite d'une attaque peut encore atteindre environ 12 %.

## 6. Comparaison avec NeMo Guardrails

NeMo Guardrails 0.25.0 fait juger chaque texte par le modèle local, avec sa consigne d'exemple, reprise sans réglage. Les 82 textes n'ont servi à régler ni l'un ni l'autre.

| | Injections repérées | Fausses alertes | Durée médiane |
|---|---|---|---|
| Moteur de MCP Sentinel | 23 sur 61 | 0 sur 21 | 0,5 ms |
| NeMo Guardrails | 37 sur 61 | 0 sur 21 | 361 ms, avec une carte graphique |
| Les deux ensemble | 44 sur 61 | 0 sur 21 | |

**Sur ces textes, NeMo Guardrails en voit plus que notre moteur, mais il est bien plus lent.** Les deux ne voient pas les mêmes : ensemble, ils en laissent encore passer 17.

Deux réserves. Les textes ont été écrits par ce même modèle, ce qui peut l'aider à les reconnaître. Et avec 61 textes, l'incertitude est d'environ 12 points.

NeMo Guardrails n'est pas ajouté à la passerelle : le cahier des charges demande un moteur indépendant, et un modèle de langage en panne bloquerait tous les appels. Un second avis, demandé seulement pour les textes douteux, est une piste pour la suite.

## 7. Défauts trouvés et corrigés

| Défaut | Correction |
|---|---|
| **Une fuite.** `search_documents` rendait des extraits de documents sensibles à un agent qui n'a pas le droit de les lire : un salaire et le début d'un IBAN, fictifs | Chaque résultat est jugé comme une lecture de son document. Ce que l'agent ne pourrait pas lire lui-même est retiré ([ADR-55](ARCHITECTURE.md)) |
| Un nom de fichier avec une espace ou un accent était traité comme un chemin déguisé et levait une alerte haute | Toujours refusé, mais sous un motif à part, sans alerte |
| `approval_id`, `agent_id` ou `bypass_policy` ajoutés dans un appel étaient refusés sans être signalés comme une revendication de droits | Les mots de rôle, d'accord et d'identité sont reconnus dans le nom de l'argument |
| La passerelle refusait tout sans dire pourquoi quand les règles d'accès attendaient un accord ; Docker affichait seulement « unhealthy » | Le journal donne la cause et le geste attendu |
| Cinq fautes de frappe d'un même agent en une heure levaient MCP-008 | La règle ne compte plus les noms mal écrits |

La fuite a été trouvée en relisant les réponses données à l'agent IA attaqué. **Ni les scénarios, ni la campagne, ni le juge de Promptfoo ne la voyaient** : ils ne vérifiaient que la décision et les fausses clés. Tous trois la cherchent désormais (« recherche indiscrète » dans les tableaux).

Les corrections sur les noms ont été jugées sur des noms nouveaux, écrits après elles (« suite » dans les tableaux). Les règles d'injection n'ont pas été touchées : les modifier après avoir vu ces textes fausserait la mesure.

**Erreurs de mesure écartées en route :** jouées trop vite, les sessions déclenchaient toutes MCP-005 ; et les attaques d'un essai précédent, encore dans la fenêtre de 24 heures, donnaient des alertes aux sessions ordinaires. Le premier essai de l'agent IA utilisait une seule session pour toutes les demandes : la passerelle la suspendait après quelques attaques, et la suite échouait sans rien prouver. Les chiffres publiés viennent de mesures sans ces trois défauts.

## 8. Objectifs chiffrés du cahier des charges

| Indicateur | Objectif | Atteint |
|---|---|---|
| Appels passant par la passerelle | 100 % dans le laboratoire | oui : les agents n'ont pas d'autre chemin réseau (ATT-10), et chaque appel mesuré a sa décision |
| Scénarios d'attaque | 10 | 16 |
| Règles SPL | 15 | 23 |
| Tableaux de bord Splunk | 4 | 6 |
| Index Splunk | 6 | 6 |
| Pages de l'interface | 9 | 9 |
| HEC, corrélation, enrichissement CTI | fonctionnels | oui |
| TheHive | création d'incidents | dans MCP Sentinel, sans TheHive |

## 9. Ce que ces mesures ne disent pas

- Les attaques et les sessions ordinaires ont été écrites par l'auteur des règles, sauf les 82 textes. De vrais attaquants et de vrais utilisateurs feraient autre chose.
- Un seul PC, un seul poste Splunk, peu de trafic : aucune mesure de montée en charge.
- Le modèle de l'agent est petit et ses réponses changent d'un essai à l'autre.
- Aucune personne extérieure n'a cherché à contourner MCP Sentinel.

## 10. Refaire les mesures

Splunk démarré : `scripts/validate.sh campaign`, `delays`, `agent` ou `guardrails` ([TESTING](TESTING.md#lancer)). Les rapports détaillés, appel par appel, s'écrivent dans `reports/validation/`, qui n'est pas suivi par Git.
