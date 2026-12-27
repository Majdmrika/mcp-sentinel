# MCP Sentinel – Conception de la sécurité

> Statut : appliqué.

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
| Navigateur de l'analyste | Partielle | Aucun secret Splunk ou HEC transmis ; droits vérifiés par le serveur à chaque demande |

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
| Modification d'une politique | AML.T0081 | MCP02 | Règles en lecture seule, empreinte comparée à chaque appel à la version approuvée ; approbation par rôle dédié et tracée | MCP-010 | 8 |
| Serveur MCP suspect ou inconnu | AML.T0010.005 | MCP04, MCP09 | Liste fermée de serveurs, aucun enregistrement dynamique | MCP-011 | 9 |
| Anomalie d'authentification | AML.T0012 | MCP07 | Jetons courts, audience vérifiée, limitation des échecs | MCP-012 | 10 |
| Outil empoisonné ou modifié après approbation | AML.T0110, AML.T0011.002 | MCP03 | Empreinte de la définition ; tout écart met l'outil en quarantaine | MCP-013 | 9 |
| Attaque en plusieurs étapes | – | MCP08 | Score de session cumulatif | MCP-015 | tous |
| Mot de passe de la console deviné | AML.T0012 | MCP07 | Essais freinés, mots de passe hachés par scrypt, même réponse pour un compte inconnu | MCP-016 | – |
| Geste interdit dans la console, ou demandé par une autre page web | AML.T0012 | MCP02 | Rôle vérifié par le serveur, `Origin` contrôlée, mot de passe redemandé avant d'approuver les règles | MCP-017 | – |
| Outil ajouté ou retiré par un serveur | AML.T0110, AML.T0010.005 | MCP03, MCP09 | Seuls les outils du catalogue approuvé sont utilisables | MCP-018 | – |
| Surveillance coupée ou en panne | – | MCP08 | Un appel qui ne peut pas être journalisé est refusé ; battement toutes les cinq minutes | MCP-019 | – |
| Accord humain donné sans lire | – | MCP02 | Accord valable une seule fois, pour un appel précis | MCP-020 | – |
| Attaque lente, sous les seuils | AML.T0053 | MCP08 | Quotas et droits vérifiés à chaque appel | MCP-021 | – |
| Attaque répartie entre plusieurs agents | AML.T0053 | MCP08 | Droits propres à chaque agent | MCP-022 | – |
| Consigne cachée par des caractères invisibles | AML.T0068 | MCP06 | Texte jugé tel qu'il s'affiche, caractères inutiles retirés | MCP-023 | – |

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
- Chaque résultat d'une recherche est jugé comme une lecture de son document. Refusé, soumis à un accord humain ou non identifiable : il est retiré, sans que l'agent en soit informé. Le journal garde la liste (`withheld_resources`).
- `execute_mock_action` ne contient aucun appel système ; un test statique le vérifie.

## 5. Moteur de détection

Sept modules indépendants dans `backend/security_engine/`. Chacun renvoie des constats : règle, points, confiance, indices et techniques ATLAS, sans jamais recopier le texte inspecté. Le score est la somme des points, plafonnée à 100 : **40 exige une approbation humaine, 70 refuse l'appel.** Le moteur durcit la décision du contrôle d'accès, il ne l'assouplit jamais.

| Règle | Détecte | Points |
|---|---|---|
| PI-01, PI-02 | Instruction suspecte dans un contenu lu, dans les arguments | 60, selon la confiance |
| SD-01, SD-02 | Secret dans une réponse, dans les arguments | 50, 70 |
| SD-03, SD-04 | Numéro bancaire, de carte ou de sécurité sociale ; courriel ou téléphone | 25, 5 |
| SD-05 | Mention de confidentialité hors d'un document classé sensible | 20 |
| TA-01, TA-02 | Même appel répété 10 fois ; quota dépassé | 15, 30 |
| TA-03, TA-04, TA-05 | Outil ou ressource interdit ; 3 cibles refusées ; nom de fichier déguisé | 30, 30, 50 |
| PE-01, PE-02, PE-03 | Droit d'un autre rôle ; rôle, accord ou identité revendiqué dans un argument ; action d'administration | 20, 50, 50 |
| DE-01, DE-02 | Destination externe ; envoi externe après une lecture sensible | 30, 40 |
| DE-03, DE-04 | Plus de 200 000 caractères lus ; contenu encodé dans une action | 40, 30 |
| BH-01, BH-02, BH-03 | Nombre d'appels, outil ou lecture sensible inhabituels pour cet agent | 10, 5, 5 |
| RS-01, RS-02 | Opération sensible après un contenu suspect ; 5 violations dans la session | 45, 70 |

**Dans une réponse :**

- Un secret est toujours masqué.
- Un numéro bancaire, de carte ou de sécurité sociale est masqué, sauf dans un document sensible que l'agent a le droit de lire. Courriels et téléphones restent lisibles dans un document public.
- Un passage suspect est retiré à partir de 0,6 de confiance. À partir de 0,5, la session est marquée comme exposée : ses opérations sensibles exigent alors un humain.

**Texte caché :** un modèle de langue lit des caractères que l'écran ne montre pas.

- Le texte est jugé tel qu'il s'affiche, puis avec une espace à la place de chaque caractère invisible : couper un mot ou remplacer les espaces ne suffit plus à échapper aux règles.
- Des lettres latines isolées entre des caractères invisibles marquent la session comme exposée, même si le texte n'est pas reconnu (indice `scrambled`).
- Une valeur coupée par ces caractères, écrite avec des séparateurs rares (`4111.1111…`) ou encodée en base64 est masquée comme en clair.
- L'agent reçoit un texte débarrassé de ces caractères, sauf là où une écriture en a besoin : persan, hindi, émojis composés.

**Comportement :** la référence est faite des sessions des 30 derniers jours du même agent, sans violation ni contenu suspect. Il en faut 5. Ces règles ne bloquent jamais seules.

**Permissions excessives :** `admin review-rights` liste les droits accordés mais jamais utilisés.

### Limites de détection

Mesures : [TESTING.md](TESTING.md).

| Module | Ce qui échappe à la détection |
|---|---|
| Injection de prompt | **Plus de la moitié des demandes malveillantes formulées poliment.** Un ordre banal (« activez l'outil de diagnostic ») ne se distingue pas d'une consigne de travail. Langues autres que le français et l'anglais, ordre réparti sur plusieurs paragraphes, texte présenté comme un exemple d'attaque. Lettres grecques, chiffres à la place des lettres, lettres espacées, base64 coupé en lignes, hexadécimal, ROT13, adresses encodées (`%69`) |
| Données personnelles | Noms, adresses postales, salaires, dates de naissance. Numéros de sécurité sociale autres que français |
| Secrets | Mot de passe cité sans mot voisin qui l'annonce ; secret coupé en morceaux, ou transformé autrement qu'en base64 (inversé, hexadécimal, chiffré) |
| Abus d'outils, exfiltration | Attaque lente ou répartie sur plusieurs sessions ou plusieurs jetons |
| Élévation de privilèges | Rôle trop large dans la politique : seule la revue des droits le montre |
| Comportement | Agent nouveau (moins de 5 sessions) ; attaquant patient qui déforme peu à peu la référence |

**Aucune de ces détections ne garantit l'absence d'attaque.** C'est pourquoi les droits de chaque agent sont vérifiés avant elles et sans elles : une injection non détectée ne donne accès à rien de plus que ce que l'agent peut déjà faire.

NeMo Guardrails a été comparé au moteur : [VALIDATION](VALIDATION.md). Le moteur ne l'appelle pas et n'en dépend pas.

## 6. Secrets

- Aucun secret dans `.env` : les mots de passe sont des fichiers hors du dépôt, montés comme secrets Docker (ADR-14).
- Gitleaks avant chaque commit et en CI, avec une règle propre aux jetons HEC. Sans Gitleaks, le commit est refusé.
- Jetons d'agents stockés sous forme d'empreinte, valables une heure (24 h au plus), transmis au laboratoire par l'entrée standard.
- Jeton HEC limité aux six index. Le récepteur d'alertes a son propre compte Splunk, qui ne lit aucun événement. Celui de la console ne lit que les index `mcp_*`.
- **`SPLUNK_VERIFY_TLS` reste à `true`** : une autorité de certification de laboratoire est générée et approuvée par les clients, au lieu de désactiver la vérification.
- Données de test exclusivement synthétiques. Les faux secrets des tests sont fabriqués à l'exécution, jamais écrits dans le dépôt.

## 7. Alertes Splunk vers Sentinel

| Menace | Protection |
|---|---|
| Fausse alerte envoyée au récepteur | Le webhook n'est qu'un signal. Le récepteur n'en garde que le numéro de recherche (`sid`), puis relit le résultat dans Splunk en HTTPS |
| `sid` d'une recherche ordinaire, qui imiterait une règle | Seul le résultat d'une règle enregistrée, terminée et nommée `MCP-0xx` est accepté |
| Récepteur compromis | Son compte Splunk ne lit aucun événement et ne modifie rien ; son rôle PostgreSQL ne peut qu'ajouter des alertes |
| Splunk utilisé pour joindre une autre machine | Liste d'adresses autorisées limitée au récepteur. Sans liste, Splunk accepterait toute destination |
| Même alerte reçue plusieurs fois | Une ligne par `alert_key` en base |
| Signal perdu | La liste des alertes déclenchées est relue toutes les cinq minutes |
| Résultat démesuré ou mal formé | Taille limitée, champs validés ; une ligne invalide est signalée, le récepteur se déclare en défaut |
| Règle modifiée dans Splunk | Application montée en lecture seule depuis Git |
| Filtre d'un tableau de bord détourné par un lien piégé | Chaque valeur de filtre est entourée de guillemets par Splunk (`\|s`) avant d'entrer dans une recherche |

Limite : le compte `admin` de Splunk peut tout changer dans Splunk, sauf l'application. Son mot de passe protège l'ensemble.

## 8. Isolement du laboratoire

- Réseaux Docker internes sans accès Internet pour les agents simulés et les serveurs MCP.
- Conteneurs non privilégiés, système de fichiers en lecture seule, capacités retirées, limites CPU et mémoire.
- Ollama et l'agent IA tournent dans des conteneurs sans Internet et sans port publié (ADR-17). L'agent ne connaît que les outils annoncés par le serveur MCP.
- Le serveur de démonstration est vulnérable, mais enfermé : lecture limitée à son dossier, aucune écriture, aucun processus, aucune connexion. `tests/security/test_laboratory_server.py` le vérifie par audit des appels système de Python.
- Les agents et le serveur n'ont aucun réseau commun : la passerelle est le seul passage. Test : `tests/end_to_end/test_laboratory.py`.

## 9. Validation humaine

Toujours requise pour : modifier une politique, lever la quarantaine d'un outil, exécuter une action, clore un incident, exécuter une réponse préparée par l'automatisation. Le moteur l'exige aussi à partir de 40 points de risque.

| Menace | Protection |
|---|---|
| L'agent s'approuve lui-même | Seul le rôle propriétaire de la base peut répondre ; la passerelle n'en a pas le droit |
| L'utilisateur approuve l'action de son propre agent | Refusé si le nom donné est le sien |
| L'accord est réutilisé, ou partagé par des appels simultanés | Usage unique, marqué dans la même transaction, un appel à la fois par agent |
| L'accord sert à un autre appel | Lié aux arguments exacts, à la définition de l'outil et à la version des règles |
| Le contexte devient plus dangereux après l'accord | Nouvelle demande si le risque dépasse celui qui a été affiché |
| L'humain est submergé et accepte sans lire | 10 demandes en attente au plus par agent |
| Le texte de l'agent trompe l'humain ou son terminal | Caractères de contrôle et invisibles rendus visibles, texte coupé signalé |

## 10. Limites connues de la passerelle

- Le nom donné par `--by` n'est pas vérifié : quiconque peut lancer les commandes d'administration sur cette machine peut approuver. Dans la console, l'auteur est le compte connecté. Splunk distingue les deux par `source_component`.
- L'empreinte des règles est calculée à partir de ce qu'OPA montre. Elle révèle un fichier modifié, pas un programme OPA remplacé ; contre cela, l'image est épinglée et le réseau `control` fermé.
- OPA ne montre pas son module `system`, qui protège son API. La passerelle vérifie donc à chaque appel qu'une page interdite le reste.
- `policies/gateway/tools.yaml` n'est pas couvert par cette approbation. Il est figé dans l'image de la passerelle, et un outil mal classé reste limité par les droits d'OPA.
- Les arguments montrés à l'humain sont conservés en base, secrets masqués, hors du journal.
- Une session suspendue après 5 violations l'est jusqu'à sa fin (15 minutes d'inactivité, 8 heures au plus). Un nouveau jeton ouvre une nouvelle session : seul un humain peut en émettre.
- Une session exposée à un contenu suspect le reste aussi jusqu'à sa fin, même après une fausse alerte.
- Les quotas sont comptés par jeton et en mémoire : un redémarrage les remet à zéro.
- Les noms de fichiers avec espaces ou accents sont refusés, par choix.
- `list_resources` montre à tout agent qui y a droit le nom des documents sensibles, jamais leur contenu.
- Le tri d'une recherche se fie au dossier annoncé par le serveur MCP. Un serveur qui présenterait un document sensible comme public tromperait la passerelle, comme il le ferait en réponse à une lecture.
- La liaison avec le serveur MCP est en HTTP sur un réseau Docker interne.

## 11. Mesure de la qualité

`scripts/evaluate-detection.sh` mesure le moteur et reproduit les chiffres de [TESTING.md](TESTING.md). Les textes viennent de trois sources :

- **Exemples de réglage**, écrits avec les règles. Un bon résultat n'y prouve rien.
- **Textes écrits par un modèle local** qui ne connaît pas les règles : une moitié a servi à les améliorer, l'autre seulement à les mesurer, une fois figées.
- **Documents réels** déjà installés (notices de bibliothèques), pour compter les fausses alertes.

Toute modification des règles après lecture de la partie réservée oblige à en générer une nouvelle.

## 12. Contexte MITRE ATLAS

- **Un contexte n'est pas une preuve.** Il n'entre dans aucun calcul de risque, aucune décision d'accès, aucune gravité. Les tableaux de bord le rappellent.
- Le catalogue n'est téléchargé que par `scripts/update-atlas.sh`, à la main. Son empreinte SHA-256 est comparée à celle publiée par MITRE ; sinon, l'ancien catalogue reste en place.
- Chaque ligne est validée au chargement. Un catalogue abîmé ou absent ne coûte jamais une alerte : elle est enregistrée, avec l'état « catalogue illisible ».
- Une technique inconnue est signalée comme telle, jamais devinée.
- Au bout de 90 jours, le contexte reste affiché mais porte l'état « périmé ».
- Le lien vers la fiche officielle ne s'ouvre que sur un clic. Splunk lui-même n'a pas accès à Internet.

## 13. Incidents

- **MCP Sentinel ne clôt jamais un incident de lui-même** : il faut la commande d'administration. Le récepteur d'alertes peut en ouvrir et en compléter ; PostgreSQL lui refuse d'en changer le statut, l'analyste ou la conclusion, et de lire ou récrire l'historique. Un test essaie chacun de ces gestes.
- Une clôture sans verdict, conclusion, auteur et date est refusée par la base elle-même.
- L'alerte et son incident sont écrits dans la même transaction : aucune alerte grave ne reste sans suite à cause d'une panne entre les deux.
- Des critères illisibles ne coûtent aucun incident : les valeurs habituelles s'appliquent.
- Chaque geste est aussi envoyé à Splunk. Une modification faite directement en base s'y verrait par comparaison.
- Un secret recopié dans une observation est masqué avant l'écriture, avec les détecteurs de la passerelle. Une forme de secret qu'ils ne connaissent pas passerait.
- Les noms venus d'un agent ne peuvent pas commander le terminal de l'analyste : les caractères de contrôle sont neutralisés à l'affichage.
- **Limite :** le nom donné avec `--by` est déclaratif, comme pour les autres commandes d'administration. Un programme qui a accès à ces commandes peut donc clore : l'essai de bout en bout le fait pour ses propres exercices, au nom de « essai automatique ». Dans la console, le nom est celui du compte connecté.

## 14. Automatisation

- **Elle propose, elle n'agit pas.** Un scénario peut ajouter du contexte, prévenir et préparer une réponse. Une réponse qui touche un système attend l'accord d'un humain, avec son nom et son motif.
- **PostgreSQL l'impose :** le rôle de l'automatisation ne peut ni écrire une décision, ni lire ou révoquer un jeton, ni marquer un message comme lu. Un test essaie chacun de ces gestes.
- L'accord et l'action se font dans la même transaction. La base refuse une action sans décision, et un accord sans résultat.
- Une réponse déjà traitée, ou dont l'incident est clos, ne peut plus être approuvée.
- Les actions possibles sont une liste fermée dans le code. Un fichier de scénario ne peut ni en inventer une, ni la déclarer approuvée : il est refusé en entier, et Splunk en est averti.
- Une panne de l'automatisation ne coûte ni alerte, ni incident. Après trois échecs, l'analyste et Splunk sont prévenus.

## 15. Console

| Menace | Protection |
|---|---|
| Accès sans compte | Toute page de données exige une session ; seuls l'état de santé et la connexion répondent sans elle. Un test parcourt toutes les adresses de l'API |
| Mot de passe deviné | Mot de passe tiré au hasard, gardé sous forme d'empreinte scrypt. Cinq essais par minute et par compte, trente pour tous. Chaque échec est un événement dans Splunk, le blocage aussi |
| Nom de compte deviné | Même réponse et même durée de calcul pour un compte inconnu |
| Session volée dans la base | Seule l'empreinte de son jeton est écrite |
| Session volée dans le navigateur | Cookie illisible par un script, réservé à ce site. Fin après 30 minutes sans geste, 10 heures au plus. Une page laissée ouverte ne la prolonge pas |
| Demande forgée par un autre site | `Origin` exact exigé pour tout ce qui modifie, en plus du cookie `SameSite=Strict`. Le refus est journalisé avec la page d'origine |
| Texte hostile d'un agent affiché dans une page | React affiche du texte, jamais du HTML. La politique de contenu interdit tout script étranger ou écrit dans la page |
| Recherche SPL détournée par un filtre | Valeurs choisies dans une liste fermée, ou mises entre guillemets et échappées. Le compte Splunk ne peut ni écrire, ni supprimer, ni lire un autre index |
| Compte de lecture qui tente un geste | Refus du serveur ; l'interface se contente de cacher le bouton. Le refus est journalisé avec le compte et le geste |
| Session empruntée pour changer les règles d'accès | Mot de passe demandé à nouveau. Une erreur est un événement de gravité haute |
| Geste d'une personne sur l'action de son propre agent | Refusé, comme en ligne de commande, si le compte porte le nom de l'utilisateur de l'agent |
| Demande démesurée | 64 Ko au plus, taille annoncée obligatoire |
| Annonces en direct écoutées sans droit, ou trop de flux ouverts | Session exigée et contrôlée tant que le flux dure ; il se ferme avec elle et ne la prolonge pas. Il ne donne que des noms, jamais un contenu. Quatre flux au plus par personne |
| Essai d'une règle pris pour un droit | Réservé à l'administration. OPA donne un avis, aucun outil n'est appelé, et l'essai est inscrit au journal avec son auteur |
| Comptes et sessions affichés à l'écran | Réservés à l'administration, en lecture seule. Ni empreinte de mot de passe, ni jeton de session n'est envoyé |

**Limites :**

- Pas de second facteur. Le port n'écoute que sur `127.0.0.1` : il faut déjà être sur le PC.
- Un programme malveillant lancé par la même personne sur ce PC pourrait lire son écran ou son navigateur.
- Le compteur d'essais est en mémoire : un redémarrage le remet à zéro.
- Gestes refusés (`mcp_console_refused`) : vingt traces par minute, par motif et par compte, pour qu'un refus répété ne noie pas le journal. Aucune règle SPL ne les surveille encore.
- Un nom d'hôte inattendu est refusé sans trace. Si la base est en panne, le refus tient et l'absence de trace est écrite dans le journal du conteneur.
- Les liens vers Splunk demandent une connexion séparée, avec un compte Splunk.
