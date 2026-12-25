# Machine louée des phases 7 à 9

Elle fera tourner OpenCTI, TheHive, Cortex et Shuffle ([ADR-39](../../ARCHITECTURE.md)). Règles de sécurité :
[SECURITY_DESIGN §12](../../SECURITY_DESIGN.md#12-machine-louée-pour-les-phases-7-à-9). Prix :
[RISKS, R-01](../../RISKS.md#r-01--mémoire-insuffisante-pour-les-phases-7-à-9).

**État : une première machine a été créée sans adresse IP publique ; elle est à recréer.** Le script de préparation a
été [essayé dans un conteneur](../../TESTING.md#machine-louée--script-de-préparation-2026-12-25), pas encore sur la vraie
machine.

## Clé SSH

Une clé réservée à cette machine, dans Ubuntu sur le PC : `~/.ssh/mcp_sentinel_lab`. Elle n'a pas de phrase de passe,
pour que les services puissent l'utiliser. Pour la créer sur un autre PC :

```bash
ssh-keygen -t ed25519 -N '' -C mcp-sentinel-lab -f ~/.ssh/mcp_sentinel_lab
```

Copier la partie **publique**, la seule à donner à OVHcloud (depuis PowerShell) :

```powershell
wsl -d Ubuntu-24.04 -- cat /home/sentinel/.ssh/mcp_sentinel_lab.pub | Set-Clipboard
```

## 1. Créer la machine (OVHcloud, projet Public Cloud)

Les noms ci-dessous viennent de la documentation française d'OVHcloud, sauf ceux de l'alerte, trouvés en anglais.

1. **Alerte de dépense d'abord** : *Cost center*, *Estimate of my next invoice*, *Create an alert*. Elle envoie un
   e-mail ; **elle n'arrête rien**.
2. *Compute*, *Instances*, *Créer une instance*, puis, dans l'ordre du formulaire :

| Réglage | Valeur | Pourquoi |
|---|---|---|
| *Nom de l'instance* | `sentinel-lab` | |
| *Sélectionner une région* | Gravelines | En France |
| *Sélectionnez un modèle* | `B3-32` | 8 cœurs, 32 Go de mémoire, 200 Go de disque |
| *Sélectionnez une image* | Ubuntu 24.04 | La même que sur le PC, exigée par le script |
| *Sélectionnez une clé SSH* | la clé **publique** ci-dessus | La clé privée ne quitte jamais le PC |
| *Paramètres de snapshot* | désactivé | Activé par défaut, et payant |
| *Paramètres réseau*, réseau privé | aucun | Inutile ici, et une *Gateway* empêche l'adresse *Basic* |
| ***Attribuer une IP publique*** | **activé**, *IP publique Basic (liée à l'instance)* | **Désactivé par défaut.** Se choisit seulement à la création |
| *Facturation* | ***À l'heure*** | Au mois, le choix est irréversible et la suspension ne fait rien économiser |
| *Instance flexible* | non | Son disque est limité à 50 Go |
| *Script de post-installation* | vide | Le script est lancé ensuite, depuis le PC |

Avant *Créer mon instance*, relire dans le résumé : `B3-32`, à l'heure, **IP publique**.

**Machine créée sans adresse publique** : la documentation ne décrit aucun moyen d'en ajouter une simple ensuite.
Supprimer la machine tant qu'elle est vide (menu `…`, *Supprimer*), puis la recréer. La suppression n'efface pas
les *snapshots* : les supprimer aussi, sinon ils restent facturés.

## 2. La préparer

Depuis Ubuntu sur le PC, `ADRESSE` étant l'adresse IP de la machine :

```bash
scp -i ~/.ssh/mcp_sentinel_lab scripts/setup-remote.sh scripts/install-docker.sh ubuntu@ADRESSE:
ssh -i ~/.ssh/mcp_sentinel_lab ubuntu@ADRESSE sudo bash setup-remote.sh
```

À la première connexion, SSH affiche l'empreinte de la machine. La comparer à celle qu'Ubuntu écrit au démarrage,
dans la console VNC de l'espace client, avant de répondre `yes`.

Le script ferme les mots de passe et le compte `root`, n'ouvre que le port 22, active les mises à jour de sécurité et
installe Docker. Il refuse de continuer si aucune clé n'est enregistrée, et échoue si un autre port est ouvert.

## 3. Après chaque séance : suspendre

Menu `…` de la machine, ***Shelve***. Pour reprendre : ***Unshelve***.

- **Éteindre ne suffit pas** : une machine arrêtée est facturée au même prix.
- Suspendue, elle garde son disque (dans une sauvegarde) et son adresse IP. Ce qui était en mémoire est perdu.
