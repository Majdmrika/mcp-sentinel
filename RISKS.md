# MCP Sentinel – Registre des risques

> Révisé en fin de Phase 6, 2026-12-24. Probabilité (P) et impact (I) : faible, moyen, élevé. À réviser à chaque fin de phase.

| ID | Risque | P | I | Réponse | Échéance |
|---|---|---|---|---|---|
| R-01 | Mémoire insuffisante pour les phases 7 à 9 | élevé | élevé | **Décidé le 2026-12-25 :** machine Linux louée, détail ci-dessous | avant Phase 7 |
| R-02 | Fin de l'essai Splunk le **22/02/2027**, perte des alertes | élevé | élevé | Demander la licence Developer, détail ci-dessous | **janvier 2027** |
| R-03 | Licence TheHive refusée faute d'adresse admise | moyen | élevé | Détail ci-dessous | avant Phase 8 |
| R-04 | Publication accidentelle de fichiers personnels par le dépôt Git du profil Windows | moyen | élevé | MCP Sentinel est hors du profil ; **le risque demeure pour l'autre projet**, détail ci-dessous | votre décision |
| R-05 | Avast intercepte le HTTPS et corrompt des téléchargements | faible | moyen | Sans effet dans Ubuntu, détail ci-dessous | contourné |
| R-06 | Splunk instable ou lent sous 3,5 Go et sous WSL2 | faible | élevé | **Mesuré :** 2,4 Go, règles exécutées en 0,3 s en moyenne, aucun passage sauté. Recherches décalées, index plafonnés ; repli 10.4.6 | suivi |
| R-07 | Faux positifs ou contournement des détecteurs | élevé | moyen | **Constaté :** 38 injections sur 61 échappent aux règles. Droits vérifiés avant la détection et sans elle ; limites publiées ; second avis par NeMo Guardrails à évaluer | Phase 11 |
| R-08 | Contournement par un client d'ancienne version du protocole | moyen | élevé | Tests dédiés ; refus si les contrôles ne s'appliquent pas à l'identique | Phase 3 |
| R-09 | Changements du SDK MCP v2 (rythme élevé, *middleware* provisoire) | moyen | moyen | Version figée, API bas niveau, tests de contrat | continu |
| R-10 | Build Windows Insider : régression de WSL ou du réseau | moyen | moyen | Sauvegarde des volumes, configuration entièrement reproductible | continu |
| R-11 | Socket Docker exposé à Cortex | moyen | élevé | Hôte Docker dédié ou Docker isolé ; analyseurs sur liste fermée | Phase 8 |
| R-12 | Perte ou doublon d'événements vers Splunk | faible | moyen | **Vérifié :** Splunk arrêté puis relancé, aucune perte. Accusés HEC, `event_id` | traité |
| R-13 | Dépassement des 500 Mo/jour, recherches bloquées | faible | élevé | **Mesuré :** 7,9 Mo un jour d'essais intensifs. Alerte à 70 % ; pas de plafond d'envoi | suivi |
| R-14 | Règles SPL redondantes avec la passerelle | moyen | moyen | Logique propre à Splunk exigée ([SECURITY_DESIGN §3](SECURITY_DESIGN.md)) ; tests positifs et négatifs pour chaque règle, exécutés dans Splunk | traité |
| R-15 | Composant compromis dans la chaîne d'approvisionnement | faible | élevé | En place : verrouillage avec empreintes, images par *digest*, actions GitHub par SHA, délai de 7 jours, scripts d'installation npm désactivés | continu |
| R-16 | Périmètre trop large pour une personne | élevé | moyen | Priorité : passerelle, détection, Splunk. Un socle démontrable existe dès la Phase 6 | continu |
| R-17 | Modèle local trop faible pour appeler les outils correctement | moyen | faible | Constaté en Phase 2 : le modèle appelle les outils correctement, avec des erreurs qu'il corrige. Les tests reposent sur le simulateur | suivi |
| R-18 | WSL s'arrête, conteneurs compris, quand aucun terminal Ubuntu n'est ouvert | élevé | moyen | Lancer la pile au premier plan ([README](README.md)). Les règles relisent sept jours à la reprise : l'alerte arrive en retard, elle n'est pas perdue | suivi |
| R-19 | Ollama (2,4 Go) et Splunk (3,5 Go) ne tiennent pas ensemble confortablement | élevé | faible | Profil `llm` séparé, démarré seulement pour les démonstrations | étape 6.1 |
| R-20 | Le journal PostgreSQL grossit si Splunk reste arrêté | faible | moyen | Rafales limitées à la porte d'entrée ; événements livrés depuis plus de 30 jours retirés | traité |
| R-21 | Machine louée exposée à Internet | moyen | élevé | SSH par clé seulement, aucun service publié, aucun secret du socle ([SECURITY_DESIGN §12](SECURITY_DESIGN.md#12-machine-louée-pour-les-phases-7-à-9)) | Phase 7 |
| R-22 | Machine louée oubliée allumée : environ 207 € TTC par mois au lieu de 20 à 25 | moyen | moyen | Alerte de dépense réglée avant la création, machine suspendue après chaque séance ([guide](infrastructure/remote/README.md)) | Phase 7 |

## R-01 – Mémoire insuffisante pour les phases 7 à 9

Le socle occupe environ 8 Go. OpenCTI demande environ 18 Go selon les minimums par composant (32 Go pour un hôte selon l'éditeur), TheHive et Cortex 8 Go, Shuffle au moins 4 Go. La machine en a 15,8.

| Option | Ce qu'elle permet | Limite |
|---|---|---|
| **A. 32 Go de RAM** | Socle + TheHive + Cortex, puis Shuffle | OpenCTI en alternance et sous les recommandations de l'éditeur |
| **B. 64 Go de RAM** | Chaîne complète | Le BIOS annonce 64 Go ; **compatibilité à confirmer auprès d'ASUS avant tout achat** |
| **C. Machine Linux distante de 32 Go, allumée à la demande** | Phases 7 à 9 sans toucher au portable | Coût d'usage, liaison chiffrée à sécuriser |
| **D. Rester à 16 Go** | Services lancés un par un | Le critère « une alerte Splunk devient un incident TheHive » n'est pas démontrable en direct |

**Décision du 2026-12-25 : option C, une machine Linux louée chez OVHcloud, modèle b3-32.** Une première machine, créée sans adresse IP publique, est à recréer. Marche à suivre : [guide](infrastructure/remote/README.md).

Prix relevés le 2026-12-25 pour 32 Go de mémoire et au moins 8 cœurs, hors taxes :

| Hébergeur et modèle | Allumée | À l'arrêt | 60 h par mois, TTC |
|---|---|---|---|
| **OVHcloud b3-32**, 8 cœurs, 200 Go | 0,2365 € par heure : calcul 0,2046, disque 0,0292, adresse IP 0,0027 | « Suspendue » : sauvegarde du disque et adresse IP (2 € par mois), données conservées | ≈ 19 €, plus la sauvegarde : 0,011 € HT par Go et par mois, soit 2,60 € TTC au plus |
| Scaleway BASIC2-A8C-32G, 8 cœurs | ≈ 0,138 € par heure | disque et adresse IP facturés | ≈ 27 € avec 100 Go |
| Hetzner CX53, 16 cœurs, 320 Go | 29,99 € par mois au plus | facturée de la même façon | ≈ 36 €. **En rupture ce jour-là** |

Éteindre OVHcloud depuis Linux ne suffit pas : une machine arrêtée reste facturée au même prix, il faut la **suspendre** (*shelve*) depuis l'espace client.

Les trois services ensemble demandent environ 30 Go : ils tiendront de justesse. Au besoin, OpenCTI sera arrêté pendant les essais de TheHive et de Shuffle.

Depuis le 1er octobre 2026, OVHcloud facture à part le disque local et l'adresse IP. Ces prix ont été relus dans son [catalogue public](https://api.ovh.com/1.0/order/catalog/public/cloud?ovhSubsidiary=FR).

Sources : [prix OVHcloud](https://blog.ovhcloud.com/en/posts/pricing-evolution-of-public-cloud-bare-metal-and-vps-at-ovhcloud/), [prix séparés du disque et de l'adresse IP](https://blog.ovhcloud.com/en/posts/public-cloud-pricing-update-october-2026/), [états d'une machine OVHcloud](https://docs.ovhcloud.com/en/guides/public-cloud/compute/suspend-or-pause-an-instance), [offre Hetzner](https://www.hetzner.com/cloud/cost-optimized/), [facturation Hetzner](https://docs.hetzner.com/cloud/billing/faq/), [prix Scaleway](https://www.scaleway.com/en/pricing/virtual-instances/) (lus par un moteur de recherche, le site refusant la lecture automatique), [facturation Scaleway](https://www.scaleway.com/en/docs/instances/faq/), [besoins d'OpenCTI](https://filigran.io/docs/deploy/plan/sizing/).

## R-02 – Fin de l'essai Splunk

L'essai a démarré le 2026-12-24 et se termine le **22/02/2027**. Ensuite, sans autre licence, Splunk Free supprime les alertes et l'authentification.

- Demander la licence Developer en janvier. Elle exige un compte Splunk, une inscription au programme et l'acceptation d'un contrat : **ces démarches vous reviennent**.
- Si elle est refusée, terminer les phases 7 à 11 avant cette date.
- Ne pas recréer les volumes de Splunk pour prolonger l'essai : ce serait contraire à ses conditions.

## R-03 – Licence TheHive

L'éditeur refuse Gmail et les fournisseurs gratuits : il faut une adresse professionnelle ou universitaire. Sans licence, TheHive passe en lecture seule après 14 jours. À défaut d'adresse admise, la Phase 8 devra être démontrée pendant ces 14 jours ; les incidents restent de toute façon conservés dans la base de MCP Sentinel.

## R-04 – Dépôt Git du profil Windows

Le dossier du profil Windows est lui-même un dépôt Git relié à un dépôt GitHub sans rapport avec ce projet. Des fichiers de configuration et d'historique potentiellement sensibles y apparaissent comme non suivis. Un `git add .` suivi d'un `git push` depuis ce dossier les publierait.

- Créer MCP Sentinel **hors** du profil : `C:\dev\mcp-sentinel`.
- Déplacer l'autre projet dans son propre dossier. **Rien n'a été modifié** : cela demande votre décision.

## R-05 – Interception HTTPS par Avast

Constat : le certificat présenté pour `pypi.org` et `files.pythonhosted.org` est émis par « Avast Web/Mail Shield Root », et `pip` a échoué avec `InvalidChunkLength`. Le lien de cause à effet est probable, non prouvé.

- Phase 1 : dans Ubuntu, les certificats reçus sont ceux des éditeurs. Python, Docker et Gitleaks s'installent sans exception. Sous Windows, `npm` a fonctionné.
- Si l'erreur revient sous Windows : ajouter une exception dans Avast pour le registre concerné.
- **Exclu** : désactiver la vérification TLS dans `pip`, `npm` ou Docker.
