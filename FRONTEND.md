# Interface

Console de MCP Sentinel : une application React servie par l'API, sur <http://127.0.0.1:8200>. Ce document dit comment elle est rangée et quelles règles elle suit. Les versions sont dans [TECH_STACK](TECH_STACK.md), les essais dans [TESTING](TESTING.md).

## Rangement

| Dossier de `frontend/src/` | Contenu |
|---|---|
| `design/` | Couleurs, polices, thème, menu large ou réduit |
| `components/ui/` | Bouton, fenêtre, liste, champ, tableau, message, infobulle. Ne connaissent rien au projet |
| `components/` | Page, panneau, attente, erreur, badges, geste d'analyste, graphiques |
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
