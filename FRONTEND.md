# Interface

Console de MCP Sentinel : une application React servie par l'API, sur <http://127.0.0.1:8200>. Ce document dit comment elle est rangée et quelles règles elle suit. Les versions sont dans [TECH_STACK](TECH_STACK.md), les essais dans [TESTING](TESTING.md).

## Rangement

| Dossier de `frontend/src/` | Contenu |
|---|---|
| `design/` | Couleurs, polices, thème, menu large ou réduit |
| `components/ui/` | Bouton, fenêtre, liste, champ, tableau, message, infobulle. Ne connaissent rien au projet |
| `components/` | Page, panneau, attente, erreur, badges, geste d'analyste |
| `components/charts/` | Colonnes, barres, grille, graphe et chronologie |
| `components/shell/` | Cadre commun : menu et compteurs, recherche, messages, compte, direct, coupure |
| `features/<domaine>/` | Une page par fichier `…Page.tsx`, et ce qui ne sert qu'à elle |
| `hooks/` | Adresse et filtres, session, lecture de l'API |
| `services/` | Appels à l'API, types des réponses, mots affichés, dates et nombres |
| `../e2e/` | Essais dans un vrai navigateur |

**Ajouter une page** : créer `features/<domaine>/<Nom>Page.tsx` avec un export par défaut, l'inscrire dans `PAGES` (`App.tsx`) et dans `components/shell/menu.ts`, puis dans la liste de `e2e/pages.spec.ts`.

## Règles suivies

- **Rien n'est inventé.** Une page n'affiche que ce que l'API a répondu. Une erreur n'est jamais montrée comme une liste vide, et une attente ne montre aucun chiffre.
- **Un geste demande une fenêtre et un motif.** Rien ne part au premier clic. Le serveur contrôle le rôle : cacher un bouton est un confort, pas une protection.
- **La couleur n'est jamais seule.** Une gravité est une jauge, une décision est un signe, et le mot est toujours écrit.
- **Aucun secret dans le navigateur.** L'interface ne parle qu'à l'API de la console. Elle ne reçoit ni jeton HEC ni identifiant Splunk.
- **Un tri porte sur toutes les lignes.** Un tableau complet se trie dans le navigateur. Une liste lue page par page est triée par le serveur (`onOrder`) : trier la seule page affichée ferait croire à un classement qui n'existe pas.

## Graphiques

| Dessin | Fichier | Fait avec |
|---|---|---|
| Colonnes au fil du temps, barres | `charts.tsx`, `overTime.tsx` | HTML |
| Grille des types d'attaque | `HeatTable.tsx` | un vrai tableau HTML, une couleur par case |
| Qui a demandé quoi : agent, outil, ressource | `Flows.tsx`, placé par `arrange.ts` | boutons HTML et rubans SVG |
| Chronologie d'un incident ou d'une enquête | `Chronology.tsx`, lignes choisies par `lanes.ts` | ECharts, sur un canevas |

Le même cadre vaut pour tous :

- **Chaque chiffre dessiné se lit aussi en texte**, dans un tableau de la page ou sous « Voir les chiffres ». Un canevas est muet pour un lecteur d'écran.
- **Rien n'est coupé en silence.** Au-delà de 12 noms par colonne ou de 8 agents par chronologie, les autres sont réunis et comptés. Une limite atteinte est écrite, avec le vrai total.
- **Un dessin qui échoue n'emporte pas la page** : `<Failure instead={…}>` le remplace par une phrase.
- **Rien ne se cache derrière autre chose.** Dans la chronologie, une attaque qui dure se dessine sous les plus courtes, et chaque décision a sa hauteur : une session enchaîne ses appels en quelques secondes.
- Une couleur a le même sens partout : celle d'une décision, d'une gravité, ou une seule teinte pour une quantité.

ECharts n'est demandé que par une page qui a une chronologie à montrer, et seuls les morceaux employés sont envoyés. Deux précautions, à garder si l'on ajoute un dessin :

- `renderMode: "richText"` pour les infobulles : le mode habituel écrit des attributs `style`, que la politique du navigateur refuse ;
- les textes passent par `plain()` : `{mot|texte}` a un sens pour ECharts, et un nom d'agent vient de l'extérieur.

Un canevas ne lit pas les feuilles de style : `usePalette()` lui donne les couleurs du thème, et les redonne quand il change.

## Politique du navigateur

`backend/api/security.py` interdit tout script, style ou police qui ne vient pas de la console. Trois conséquences :

- les balises `<style>` sont interdites : Base UI est entouré de `<CSPProvider disableStyleElements>` ;
- les petits fichiers ne sont pas recopiés en `data:` (`assetsInlineLimit: 0`) ;
- les polices Inter et JetBrains Mono sont servies par la console.

Les essais lisent cette politique dans le fichier Python et échouent à la première infraction.

## Lecture des données

`useApi(adresse, secondes?)` lit une adresse et la relit si on le demande, tant que l'onglet est visible.

| Situation | Ce qui se passe |
|---|---|
| Changement de filtre ou de page | L'ancienne réponse reste affichée jusqu'à la nouvelle |
| Relecture automatique ou annoncée | Signalée au serveur : elle ne prolonge pas la session |
| La console ne répond plus | Un bandeau donne l'heure de la dernière réponse. Un essai toutes les 5 s, puis tout est relu |
| Déconnexion ou session finie | Tout ce qui avait été lu est effacé de la mémoire |

### Mise à jour en direct

Le serveur annonce ce qui change par `/api/stream` ([format](API_DOCUMENTATION.md#annonces-en-direct)). Une annonce ne porte qu'un nom, comme `incidents` : l'écran relit alors les adresses que ce nom concerne, et chaque lecture repasse par les contrôles de l'API.

- La liste `CONCERNED` de `services/live.ts` relie chaque nom à ses adresses. Un test échoue si le serveur annonce un nom qui n'y est pas.
- Une rafale d'annonces ne provoque qu'une relecture, une demi-seconde plus tard.
- Un onglet caché ferme son flux : le navigateur n'accorde que six connexions à la console.
- Après une coupure, tout ce qui est affiché est relu.
- Les chiffres lus dans Splunk gardent leur rythme de 30 à 60 secondes : un événement y arrive quelques secondes après la base, et une règle de détection y passe toutes les 5 ou 15 minutes.

## Apparence

Sombre par défaut ; clair ou « comme le système » dans le menu du compte. Le choix reste dans le navigateur. Un rapport s'imprime toujours en clair.

| Largeur | Menu |
|---|---|
| Moins de 768 px | Tiroir |
| De 768 à 1439 px | Icônes, dépliable |
| 1440 px et plus | Déplié, réductible |

Les animations durent moins d'un quart de seconde et s'arrêtent si le système demande moins de mouvement.

## Clavier

| Touche | Effet |
|---|---|
| `Ctrl` `K` | Chercher une page, un numéro d'incident, un agent ou un texte |
| `Échap` | Fermer la fenêtre ou le menu |
| `Tab` | Le premier arrêt propose d'aller droit au contenu |

## Essais dans le navigateur

`npm --prefix frontend run e2e` ouvre l'interface construite avec des réponses fictives. Pour jouer les mêmes pages et les vrais parcours sur une vraie console, donner son adresse :

| Variable | Contenu |
|---|---|
| `CONSOLE_URL` | Adresse de la console, par exemple `http://127.0.0.1:8200` |
| `CONSOLE_NAME`, `CONSOLE_PASSWORD_FILE` | Compte, et fichier qui contient son mot de passe |
| `CONSOLE_INCIDENT`, `CONSOLE_ALERT` | Numéro d'un incident ouvert et identifiant d'une alerte |
| `CONSOLE_INCIDENT_TO_CLOSE` | Incident que l'essai a le droit de clore ; sans lui, ce parcours est passé |
| `CONSOLE_RESPONSES=1` | Permet de refuser une réponse et d'en approuver une autre, ce qui **révoque les jetons d'un agent** |

Ces parcours écrivent pour de vrai : notes, incidents, journal. Rien de cela ne s'efface. Les jouer sur une pile jetable.
