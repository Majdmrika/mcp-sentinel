# MCP Sentinel – Registre des risques

> Révisé en fin de Phase 6, 2026-12-24. Probabilité (P) et impact (I) : faible, moyen, élevé. À réviser à chaque fin de phase.

| ID | Risque | P | I | Réponse | Échéance |
|---|---|---|---|---|---|
| R-01 | Mémoire insuffisante pour OpenCTI, TheHive, Cortex et Shuffle | certain | moyen | Fonctions reprises dans MCP Sentinel et Splunk : détail ci-dessous | traité |
| R-02 | Fin de l'essai Splunk le **22/02/2027**, perte des alertes | élevé | élevé | Demander la licence Developer, détail ci-dessous | **janvier 2027** |
| R-04 | Publication accidentelle de fichiers personnels par le dépôt Git du profil Windows | moyen | élevé | MCP Sentinel est hors du profil ; **le risque demeure pour l'autre projet**, détail ci-dessous | votre décision |
| R-05 | Avast intercepte le HTTPS et corrompt des téléchargements | faible | moyen | Sans effet dans Ubuntu, détail ci-dessous | contourné |
| R-06 | Splunk instable ou lent sous 3,5 Go et sous WSL2 | faible | élevé | **Mesuré :** 2,4 Go, règles exécutées en 0,3 s en moyenne, aucun passage sauté. Recherches décalées, index plafonnés ; repli 10.4.6 | suivi |
| R-07 | Faux positifs ou contournement des détecteurs | élevé | moyen | **Constaté :** 38 injections sur 61 échappent aux règles. Droits vérifiés avant la détection et sans elle ; limites publiées ; NeMo Guardrails évalué : 37 sur 61 vues, 44 avec notre moteur ([VALIDATION §6](VALIDATION.md)), non intégré | Accepté, piste ouverte |
| R-08 | Contournement par un client d'ancienne version du protocole | moyen | élevé | Tests dédiés ; refus si les contrôles ne s'appliquent pas à l'identique | Phase 3 |
| R-09 | Changements du SDK MCP v2 (rythme élevé, *middleware* provisoire) | moyen | moyen | Version figée, API bas niveau, tests de contrat | continu |
| R-10 | Build Windows Insider : régression de WSL ou du réseau | moyen | moyen | Sauvegarde des volumes, configuration entièrement reproductible | continu |
| R-12 | Perte ou doublon d'événements vers Splunk | faible | moyen | **Vérifié :** Splunk arrêté puis relancé, aucune perte. Accusés HEC, `event_id` | traité |
| R-13 | Dépassement des 500 Mo/jour, recherches bloquées | faible | élevé | **Mesuré :** 7,9 Mo un jour d'essais intensifs. Alerte à 70 % ; pas de plafond d'envoi | suivi |
| R-14 | Règles SPL redondantes avec la passerelle | moyen | moyen | Logique propre à Splunk exigée ([SECURITY_DESIGN §3](SECURITY_DESIGN.md)) ; tests positifs et négatifs pour chaque règle, exécutés dans Splunk | traité |
| R-15 | Composant compromis dans la chaîne d'approvisionnement | faible | élevé | En place : verrouillage avec empreintes, images par *digest*, actions GitHub par SHA, délai de 7 jours, scripts d'installation npm désactivés | continu |
| R-16 | Périmètre trop large pour une personne | élevé | moyen | Priorité : passerelle, détection, Splunk. Un socle démontrable existe dès la Phase 6 | continu |
| R-17 | Modèle local trop faible pour appeler les outils correctement | moyen | faible | Constaté en Phase 2 : le modèle appelle les outils correctement, avec des erreurs qu'il corrige. Les tests reposent sur le simulateur | suivi |
| R-18 | WSL s'arrête, conteneurs compris, quand aucun terminal Ubuntu n'est ouvert | élevé | moyen | Lancer la pile au premier plan ([README](README.md)). Les règles relisent sept jours à la reprise : l'alerte arrive en retard, elle n'est pas perdue | suivi |
| R-19 | Ollama (2,4 Go) et Splunk (3,5 Go) ne tiennent pas ensemble confortablement | élevé | faible | Profil `llm` séparé, démarré seulement pour les démonstrations | étape 6.1 |
| R-20 | Le journal PostgreSQL grossit si Splunk reste arrêté | faible | moyen | Rafales limitées à la porte d'entrée ; événements livrés depuis plus de 30 jours retirés | traité |
| R-21 | Catalogue ATLAS périmé | moyen | faible | Valable 90 jours ; jours restants affichés dans le cinquième tableau de bord ; `scripts/update-atlas.sh` | mars 2027 |
| R-22 | Machine OVHcloud créée le 2026-12-25, inutilisée, peut-être encore facturée : environ 7 € TTC par jour pour le modèle prévu | élevé | moyen | **À supprimer par l'utilisateur** dans son espace client, avec ses *snapshots* et ses volumes : le projet n'y a rien installé | **tout de suite** |

## R-01 – Mémoire du PC

Le PC a 15,8 Go. Avec Splunk, Chrome et Claude ouverts, il en restait environ 1 Go le 2026-12-26.

**Décisions du 2026-12-26 : rien ne sera loué ni acheté, et Splunk reste allumé.** Les outils trop lourds du cahier des charges sont remplacés par des fonctions de MCP Sentinel et de Splunk :

| Prévu | Remplacé par | Décision |
|---|---|---|
| OpenCTI (Phase 7) | Catalogue MITRE ATLAS lu dans Splunk | ADR-39, à la demande de l'utilisateur |
| TheHive et Cortex (Phase 8) | Incidents dans MCP Sentinel et Splunk | ADR-42, choix de l'utilisateur |
| Shuffle (Phase 9) | Scénarios automatiques dans MCP Sentinel | ADR-45, en application des deux décisions ci-dessus |

**Risque restant :** ces fonctions couvrent les besoins du projet, pas toutes celles des outils d'origine. Il n'y a par exemple ni échange avec d'autres organisations, ni analyseurs tiers, ni éditeur graphique de scénarios.

## R-02 – Fin de l'essai Splunk

L'essai a démarré le 2026-12-24 et se termine le **22/02/2027**. Ensuite, sans autre licence, Splunk Free supprime les alertes et l'authentification.

- Demander la licence Developer en janvier. Elle exige un compte Splunk, une inscription au programme et l'acceptation d'un contrat : **ces démarches vous reviennent**.
- Si elle est refusée, terminer les phases 7 à 11 avant cette date.
- Ne pas recréer les volumes de Splunk pour prolonger l'essai : ce serait contraire à ses conditions.

## R-04 – Dépôt Git du profil Windows

Le dossier du profil Windows est lui-même un dépôt Git relié à un dépôt GitHub sans rapport avec ce projet. Des fichiers de configuration et d'historique potentiellement sensibles y apparaissent comme non suivis. Un `git add .` suivi d'un `git push` depuis ce dossier les publierait.

- Créer MCP Sentinel **hors** du profil : `C:\dev\mcp-sentinel`.
- Déplacer l'autre projet dans son propre dossier. **Rien n'a été modifié** : cela demande votre décision.

## R-05 – Interception HTTPS par Avast

Constat : le certificat présenté pour `pypi.org` et `files.pythonhosted.org` est émis par « Avast Web/Mail Shield Root », et `pip` a échoué avec `InvalidChunkLength`. Le lien de cause à effet est probable, non prouvé.

- Phase 1 : dans Ubuntu, les certificats reçus sont ceux des éditeurs. Python, Docker et Gitleaks s'installent sans exception. Sous Windows, `npm` a fonctionné.
- Si l'erreur revient sous Windows : ajouter une exception dans Avast pour le registre concerné.
- **Exclu** : désactiver la vérification TLS dans `pip`, `npm` ou Docker.
