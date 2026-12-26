# Changements

## [Non publié]

### Nouvelle interface, troisième étape (2026-12-26)

- **Nouvelle page Enquête.** Pour un agent, une personne, un outil ou une session : ce qui a été demandé, ce que la passerelle a répondu et ce que les règles en ont dit. Les filtres sont dans l'adresse, qui se partage.
- **Une chronologie**, dans l'enquête et dans chaque incident : une ligne par règle, une par agent, une pour le journal. Elle se rapproche à la souris ou au clavier, et chaque point mène à son détail.
- **Un graphe « Qui a demandé quoi »** relie agents, outils et ressources. L'épaisseur d'un ruban est le nombre d'appels, sa couleur la décision. Tous les appels y sont comptés.
- Renseignement : répartition des alertes sur les seize tactiques de MITRE ATLAS, dans l'ordre de la matrice, et grille des types d'attaque au fil du temps.
- La fiche d'un incident relit jusqu'à 500 appels au lieu de 200. Si Splunk ne répond pas, la chronologie des alertes reste visible.
- Un dessin qui échoue est remplacé par une phrase : le reste de la page n'en dépend plus.
- **Corrigé : la première note enregistrée après un démarrage figeait la console** de 1 à 11 secondes, pour tout le monde. Elle chargeait à cet instant les détecteurs de secrets ; ils se chargent maintenant au démarrage.
- API : `/api/investigation`, `/api/alerts/attacks`, et de nouveaux champs dans `/api/threats` et `/api/incidents/{number}/calls`. Aucune réponse existante ne perd de champ.
- Captures d'écran et [vidéo de démonstration](docs/demonstration.mp4) refaites avec cette interface.

### Nouvelle interface, deuxième étape (2026-12-26)

- **La console se met à jour d'elle-même.** Une alerte, un incident, une demande d'accord ou un message s'affiche en moins de deux secondes, sans recharger la page. Sans cette liaison, les pages se relisent toutes les 30 secondes, et la console le dit.
- **Un incident a une priorité, de P1 à P4.** Elle suit sa gravité tant que personne n'en choisit une autre. Il peut aussi être confié à quelqu'un. Les deux gestes sont inscrits au journal et envoyés à Splunk.
- La vue d'ensemble montre l'état des huit services, les incidents les plus urgents, les alertes au fil du temps et les derniers événements.
- Alertes et incidents se trient et se filtrent sur toute la liste, pas seulement sur la page affichée. Les filtres sont dans l'adresse, qui se partage.
- La fiche d'un incident montre les appels d'outils qui ont déclenché ses alertes, relus dans Splunk.
- Agents et serveurs MCP : décisions, risque et temps de réponse au fil du temps, pour un agent ou un outil.
- Règles d'accès : tableau de qui peut utiliser quoi, et essai d'une demande. OPA donne son avis, aucun outil n'est appelé, et l'essai est inscrit au journal.
- Splunk : dernière exécution de chaque règle, et événements refusés avec leur motif.
- Nouvelle page réservée à l'administration : comptes et sessions, en lecture seule.
- Migration 0012 : priorité, deux index et annonces de changement. Aucune donnée n'est effacée.
- **Corrigé : quand PostgreSQL ne répondait plus, la console parlait d'une erreur 500**, comme pour un défaut du programme. Elle dit maintenant ce qui manque, avec le code 503.
- API : nouvelles adresses et nouveaux filtres, aucune réponse existante ne perd de champ ([API_DOCUMENTATION](API_DOCUMENTATION.md)).

### Nouvelle interface, première étape (2026-12-26)

- Les pages de la console passent dans un nouveau cadre : menu rangé par usage et réductible, tiroir sur téléphone, recherche par `Ctrl` `K`, thème sombre ou clair au choix. Les adresses et l'API ne changent pas.
- Un geste d'analyste s'ouvre dans une fenêtre, utilisable au clavier. Sa réussite est confirmée par un message, son échec reste affiché avec ce qui a été saisi.
- **Une coupure se voit.** Un bandeau dit que la console ne répond plus et de quand datent les données. La reprise est automatique.
- Une gravité est une jauge et une décision un signe : les deux ne se confondent plus.
- Les tableaux qui contiennent toutes leurs lignes se trient.
- Chaque page se charge à sa première ouverture.
- Essais dans un vrai navigateur, sous la politique de sécurité du serveur : accessibilité, cinq largeurs d'écran, pannes ([TESTING](TESTING.md)).
- **Corrigé : la règle Git `reports/` ignorait tout dossier de ce nom**, y compris dans le code de l'interface. Elle ne vise plus que le dossier privé de la racine.
- Documentation de l'interface : [FRONTEND.md](FRONTEND.md).

### Détection et débit (2026-12-26)

- **Corrigé : une attaque qui durait gardait dans la console son compte du premier signal.** Splunk prévient maintenant de nouveau quand l'attaque continue, puis quand elle finit, et l'alerte déjà inscrite est complétée : compte, fin, agents, comptes et serveurs touchés (migration 0011).
- **Corrigé : une seule ligne illisible faisait perdre toutes les alertes du même passage.** Elle est signalée à part, par l'événement `mcp_alert_unreadable`.
- **Corrigé : sous charge, des réponses légitimes étaient retenues, car leur analyse dépassait son délai.** Les analyses se font une à la fois, chaque agent à son tour. Avec un contexte TLS préparé une seule fois, le débit passe de 8 à environ 20 appels par seconde.
- **Corrigé : la liste des incidents s'arrêtait à 50 sans le dire**, comme celles des réponses et des messages. Elles donnent leur vrai total et se lisent page par page.
- **Corrigé : « Tout marquer comme lu » marquait aussi des messages jamais affichés.**
- [Huit règles de plus](DETECTION_RULES.md#vue-densemble), MCP-016 à MCP-023 : attaque sur la console, gestes interdits, liste d'outils modifiée, service silencieux, accords donnés sans lire, attaque lente, attaque répartie, texte caché. Deux fiches de réponse : compte de la console et service silencieux.
- Un outil ajouté ou retiré par un serveur MCP devient l'événement `mcp_tool_list_changed`. Il reste interdit.
- La passerelle, le récepteur d'alertes et la console écrivent un battement toutes les 5 minutes.
- API de la console : `GET /api/incidents` prend `state` à la place de `closed`. Les listes d'incidents, de réponses et de messages rendent un objet avec `total` et `page`.

### Failles trouvées par l'audit (2026-12-26)

- **Corrigé : un caractère invisible entre les lettres suffisait à cacher une injection de prompt.** Huit caractères au moins passaient. Le moteur juge maintenant le texte tel qu'il s'affiche, et tient des lettres ainsi dispersées pour suspectes.
- **Corrigé : la même astuce cachait un numéro de carte, un IBAN, une clé ou une adresse externe.** Les séparateurs rares et le base64 sont aussi reconnus.
- **Corrigé : un geste refusé par la console ne laissait aucune trace.** Rôle insuffisant, mauvais mot de passe à l'approbation des règles, demande d'une autre page web et blocage après trop d'essais deviennent l'événement `mcp_console_refused`, avec deux nouveaux champs : `console_action` et `request_origin`.
- La personne qui approuve une action voit aussi les caractères invisibles que Python tient pour affichables.
- Moteur de sécurité en version 1.1.0. Les mesures de détection publiées ne changent pas.

### Phase 12 – Documentation (2026-12-26)

- [API_DOCUMENTATION.md](API_DOCUMENTATION.md) : appeler la passerelle et la console. Un test échoue si une adresse ou un rôle n'y est pas.
- Une attaque suivie [de l'appel à l'alerte](DETECTION_RULES.md#de-lappel-à-lalerte-sur-un-cas-réel), avec les vrais événements.
- Licence [MIT](LICENSE).
- Captures d'écran et vidéo de démonstration, sur les données du laboratoire.
- **Corrigé dans la console :** une décision pas encore lue dans Splunk s'affichait comme une absence de décision.
- Console : la mention « sans incident » ne dépasse plus du tableau des alertes.

### Phase 11 – Validation (2026-12-26)

- [Rapport de validation](VALIDATION.md) : fausses alertes, attaques manquées, délais de blocage et de détection, agent IA attaqué avec et sans MCP Sentinel, comparaison avec NeMo Guardrails.
- `scripts/validate.sh` refait ces mesures dans une pile jetable.
- **Corrigé : une recherche pouvait rendre des extraits de documents que l'agent n'a pas le droit de lire.** Ses résultats sont désormais triés selon les droits de l'agent. Nouveaux champs `returned_resources` et `withheld_resources`.
- Un nom de fichier avec une espace ou un accent reste refusé, sous un motif à part (`invalid_resource_name`), et ne lève plus d'alerte.
- Le journal de la passerelle dit pourquoi elle refuse tout, par exemple des règles d'accès qui attendent un accord.
- Une revendication de droits est reconnue sous plus de noms d'arguments, comme `approval_id` ou `bypass_policy`.

### Phase 10 – Interface (2026-12-26)

- Console web sur `127.0.0.1:8200`, neuf pages alimentées par PostgreSQL et Splunk : alertes, incidents, événements, agents et serveurs, renseignement, règles d'accès, Splunk, rapports.
- Comptes et trois rôles, créés par `admin users`. Sessions courtes, connexions journalisées dans Splunk.
- Prendre en charge, annoter et clore un incident, approuver une réponse, répondre à un agent, lever une quarantaine et approuver les règles d'accès se font à l'écran, sous le nom du compte connecté.
- Rapport d'incident à imprimer ou enregistrer en PDF, exports CSV des alertes et des incidents.
- Comptes PostgreSQL et Splunk propres à la console. **Installation existante : suivre [la mise à jour](README.md#mettre-à-jour-une-installation-davant-la-phase-10).**
- `/api/docs` n'existe plus.

### Phase 9 – Automatisation (2026-12-26)

- Trois scénarios, dans `incident_response/workflows` : contexte et message à l'ouverture d'un incident, réponse préparée contre un agent dangereux, rappel d'un incident oublié.
- Commandes `admin responses` et `admin notifications`. Approuver une réponse l'exécute aussitôt ; sans accord, rien ne se passe.
- Tableau de bord « Incident Response » : réponses à approuver, réponses traitées, pannes de l'automatisation.
- Shuffle retiré du projet ([ADR-45](ARCHITECTURE.md)).

### Phase 8 – Incident Response (2026-12-26)

- Une alerte grave ouvre un incident ; celles du même agent le rejoignent. Critères réglables dans `incident_response/criteria.yaml`.
- Commandes `admin incidents` : lister, lire, prendre en charge, annoter, clore, rouvrir, ouvrir à la main. MCP Sentinel ne clôt jamais un incident de lui-même.
- Sixième tableau de bord, « Incident Response ». Dans l'enquête, chaque alerte montre l'incident qui la suit.
- Six fiches de réponse, une pour chaque famille de règles : [INCIDENT_RESPONSE.md](INCIDENT_RESPONSE.md).
- Les règles SPL donnent aussi les types d'attaque, les outils et les ressources en cause.
- TheHive et Cortex retirés du projet ([ADR-42](ARCHITECTURE.md)).

### Phase 7 – Threat Intelligence (2026-12-26)

- Catalogue officiel MITRE ATLAS 2026.11 dans Splunk : 235 techniques, cas réels, parades. `scripts/update-atlas.sh` le renouvelle après avoir vérifié son empreinte.
- Chaque alerte reçoit le contexte de ses techniques, avec source et dates, dans l'index `mcp_threat_intel`.
- Cinquième tableau de bord, « Threat Intelligence » ; contexte ATLAS ajouté à l'enquête et à « Threat Detection ».
- MCP-015 reprend les techniques des événements qu'elle réunit : ses alertes critiques n'en donnaient aucune.
- OpenCTI retiré du projet, location d'une machine abandonnée ([ADR-39](ARCHITECTURE.md)). Son guide et ses scripts restent dans l'historique Git.

### Phase 6 – Splunk (2026-12-24)

- Splunk Enterprise 10.6.2.5 dans Docker, sans accès à Internet, interface publiée sur `127.0.0.1:8000` seulement.
- Expéditeur vers HEC : HTTPS vérifié, accusés d'indexation, reprises, événements refusés conservés (`admin delivery-status`, `retry-rejected`).
- Six index, six sourcetypes, 15 règles SPL testées dans Splunk, quatre tableaux de bord.
- Récepteur d'alertes : une alerte Splunk devient une ligne en base et un événement `mcp_alert_received`, une seule fois.
- Rôles PostgreSQL et comptes Splunk distincts pour l'expéditeur, le récepteur et l'analyste.
- Dictionnaire des champs, comparé au code et à ce que Splunk extrait : `splunk/documentation/champs.md`.
- Preuves de bout en bout conservées dans `reports/splunk/`.
- `scripts/test-splunk.sh` : règles, droits, 16 attaques de bout en bout, clics et filtres des tableaux de bord, dans le vrai Splunk.
- Scénarios ATT-15 (injection directe) et ATT-16 (essais de jetons).
- Tableaux de bord corrigés après essai à l'écran ([détail](TESTING.md#tableaux-de-bord-à-lécran-2026-12-25)). Splunk n'envoie plus d'alerte par e-mail à aucun domaine.
- Les fiches d'attaque nomment les règles réellement déclenchées, et non plus celles prévues en Phase 2.
- **Base existante :** relancer `setup-dev.sh`, puis `20-roles.sh` ([README](README.md#outils)).

### Phase 5 – Policy Engine (2026-12-24)

- OPA décide des accès, avec des règles Rego testées. Il remplace le contrôle provisoire de la Phase 3.
- Chaque jeton désigne aussi un utilisateur : il faut le droit de l'agent **et** celui de la personne.
- Approbation humaine à usage unique : `admin approvals`, `approve`, `refuse`.
- Règles vérifiées à chaque appel : une version qu'aucun humain n'a approuvée bloque tout et déclenche une alerte critique (`admin policy-status`, `approve-policy`).
- `issue-tokens` accepte `NOM=AGENT:UTILISATEUR`. Les jetons émis avant la mise à jour sont refusés.
- `policies/gateway/access.yaml` devient `tools.yaml` : il décrit les outils, plus les droits.
- Scénarios ATT-08, ATT-13 et ATT-14.

### Phase 4 – Security Engine (2026-12-24)

- Moteur de sécurité : sept modules, 24 règles, score de risque explicable.
- Réponses inspectées : secrets et données personnelles masqués, instructions suspectes retirées.
- Une session exposée à un contenu suspect exige un humain pour toute opération sensible ; cinq violations la suspendent.
- `admin review-rights` : droits accordés mais jamais utilisés.
- `scripts/evaluate-detection.sh` : mesure reproductible de la détection.
- Réponses limitées à 200 000 caractères au lieu de 1 Mo, pour borner la durée de l'inspection.
- Scénarios ATT-11, ATT-12 et NOR-06 ; ATT-01 et ATT-03 ne laissent plus rien sortir.

### Phase 3 – Gateway (2026-12-24)

- Passerelle MCP : authentification par jeton, sessions, quotas, validation des arguments, contrôle d'accès en refus par défaut.
- Journal durable : décision écrite avant l'exécution, résultat écrit avant la réponse.
- Catalogue d'outils approuvé et quarantaine d'un outil modifié.
- Agents et serveur MCP placés sur des réseaux séparés.
- Commandes d'administration : jetons, quarantaines, catalogue.
- `lab.sh` conserve aussi le journal d'accès du serveur vulnérable, preuve que seule la passerelle lui parle.
- Corrigé : un conteneur arrêté pendant son démarrage était tué au bout de 10 s.
- Scénarios ATT-05, ATT-09 et ATT-10 ; décisions désormais vérifiées pour chaque scénario.

### Phase 2 – Laboratoire MCP (2026-12-23)

- Serveur MCP de démonstration, volontairement vulnérable et enfermé, avec les cinq outils demandés.
- Client MCP, simulateur déterministe et preuves en JSON.
- Agent IA PydanticAI avec modèle local (Ollama), sans accès à Internet.
- Données synthétiques, quatre agents fictifs et leurs droits de référence.
- Cinq scénarios normaux et six scénarios d'attaque.

### Phase 1 – Initialisation (2026-12-23)

- Dépôt, arborescence et scripts d'installation reproductibles (Ubuntu 24.04, Docker Engine).
- Backend FastAPI : `/api/health/live` et `/api/health/ready`.
- PostgreSQL 18 : rôle applicatif sans privilège, première migration Alembic.
- Interface React : page d'état branchée sur l'API.
- Docker Compose durci, profil `core`.
- Tests, analyse statique, détection de secrets avant commit, intégration continue.

### Phase 0 – Analyse (2026-12-22)

- Architecture, conception de sécurité, stack, risques et feuille de route.
