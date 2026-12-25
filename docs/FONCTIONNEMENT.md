# Fonctionnement

## 1. Lire (`lecteurs.py`)

Chaque ligne devient un événement : une heure, une source et des champs. Le format est reconnu sur les 50 premières lignes.

| Source | Bloc `logsource` d'une règle | Champs |
|---|---|---|
| SSH | `product: linux`, `service: sshd` | `action` (`echec`, `succes`, `inconnu`, `abandon`), `user`, `src_ip`, `port`, `methode`, `host` |
| sudo | `product: linux`, `service: sudo` | `action` (`sudo`, `sudo_echec`, `sudo_refuse`), `user`, `cible`, `commande`, `host` |
| Comptes | `product: linux`, `service: auth` | `action` (`compte_cree`, `ajout_groupe`), `user`, `uid`, `groupe`, `host` |
| Web | `category: webserver` | `c-ip`, `cs-method`, `cs-uri`, `cs-uri-stem`, `cs-uri-query`, `sc-status`, `cs-user-agent`, `cs-referer` |

Quatre pièges traités ici :

- **Le nom d'utilisateur est choisi par l'attaquant.** `ssh "root from 8.8.8.8 port 22"@serveur` écrit deux adresses sur la même ligne. Seule la dernière vient de sshd, donc seule la dernière est crue.
- **rsyslog regroupe les répétitions** : `message repeated 5 times`. Compter une ligne au lieu de cinq ferait rater le seuil.
- **auth.log n'écrit pas toujours l'année.** C'est la plus récente qui ne tombe pas dans le futur.
- **Un serveur web écrit à la fin de la requête**, donc dans le désordre. Un tampon de 10 000 lignes remet l'ordre sans tout garder en mémoire.

Les adresses web sont décodées jusqu'à trois fois et les commentaires SQL enlevés : `%2527` redevient `'`, et `UNION/**/SELECT` redevient `UNION SELECT`. Les règles restent simples, et la ligne d'origine est gardée comme preuve.

## 2. Reconnaître (`sigma.py`)

Une règle Sigma dit **quoi** chercher, pas comment. Elle est transformée une seule fois en fonction Python, puis appliquée à chaque événement.

- Modificateurs gérés : `contains`, `startswith`, `endswith`, `re` (avec `i`, `m`, `s`), `all`, `cidr`, `cased`, `gt`, `gte`, `lt`, `lte`.
- Conditions gérées : `and`, `or`, `not`, parenthèses, `1 of x*`, `all of x*`, `them`.
- Le reste est refusé. Ignorer en silence une règle mal comprise serait pire que de ne pas l'avoir.

Deux champs sont ajoutés au format, qui le permet : `conseil` (que faire) et `masquee-par` (une alerte plus précise dit déjà la même chose).

## 3. Relier (`moteur.py`)

| Type | Question posée | Exemple |
|---|---|---|
| `event_count` | combien de fois ? | 10 mots de passe refusés en 5 minutes |
| `value_count` | combien de valeurs différentes ? | 6 comptes essayés, 8 adresses contre un compte, 20 pages absentes |
| `temporal` | tout cela est-il arrivé ensemble ? | la même adresse sur SSH et sur le site |
| `temporal_ordered` | et dans cet ordre ? | force brute, puis connexion, puis nouveau compte |

**Pourquoi compter des valeurs différentes ?** Un navigateur qui redemande cent fois la même image absente produit cent erreurs 404. Un attaquant qui cherche des pages cachées demande cent pages différentes. Compter les erreurs confond les deux.

**Pourquoi la mémoire ne grandit pas ?** Pour savoir s'il y a eu 10 échecs en 5 minutes, il suffit de garder les 10 derniers et de regarder l'âge du plus ancien. Une attaque d'un million d'essais coûte autant qu'une attaque de dix.

Une corrélation peut en relier une autre. « Compte créé après une intrusion » s'appuie sur « connexion réussie après une attaque », qui s'appuie sur « mots de passe testés en boucle ».

## 4. Raconter (`incidents.py`, `rapport.py`)

Les alertes sont regroupées par adresse, et l'incident prend le niveau de sa pire alerte. Une création de compte ne porte pas d'adresse dans le journal : elle est rattachée à une intrusion quand le compte, le serveur et l'heure correspondent.

| Niveau | Sens | Réaction |
|---|---|---|
| Critique | quelqu'un est probablement entré | tout de suite |
| Élevé | attaque ciblée, ou secret envoyé | dans la journée |
| Moyen | tentatives, sans signe de réussite | dans la semaine |
| Faible | bruit de fond d'Internet | pour mémoire |

## Pourquoi ces seuils

Un seuil est un choix entre rater et déranger.

- **10 échecs en 5 minutes** : une personne se trompe trois ou quatre fois, un robot essaie sans fin.
- **6 échecs en 24 heures**, niveau faible : rattrape les attaques lentes, qui passent exprès sous le premier seuil.
- **8 adresses sur un même compte en 1 heure** : chacune n'essaie que deux fois, seule la vue d'ensemble les trahit.

Sur le vrai journal SSH mesuré, 13 adresses restent sous tous les seuils, avec 5 essais au plus chacune. Descendre plus bas signalerait aussi les gens qui se trompent.

## Tests

- Dix journées simulées avec un hasard différent : toutes les attaques prévues, **et rien d'autre**. Le trafic normal contient des pièges, comme la recherche « coffret d'or = cadeau », qui ressemble à une injection SQL.
- Les seuils sont testés juste en dessous et juste au-dessus.
- Chaque règle est relue par pySigma.
- Des textes faits pour bloquer les expressions régulières (ReDoS) sont envoyés à toutes les règles web.
- `outils/mesurer.py` compare à de vraies données, `outils/verifier_attack.py` compare les techniques au fichier officiel de MITRE.
