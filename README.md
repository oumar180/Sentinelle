# Sentinelle

[![CI](https://github.com/oumar180/Sentinelle/actions/workflows/ci.yml/badge.svg)](https://github.com/oumar180/Sentinelle/actions/workflows/ci.yml)

Sentinelle lit les journaux SSH et web d'un serveur Linux, y reconnaît les attaques et raconte chaque intrusion dans l'ordre : comment l'attaquant est arrivé, ce qu'il a ouvert, ce qu'il a laissé derrière lui.

![Rapport d'une journée simulée : trois intrusions, deux attaques sérieuses](docs/rapport.png)

## Essayer

Il faut Python 3.11 ou plus récent.

```bash
git clone https://github.com/oumar180/Sentinelle.git
cd Sentinelle
python3 -m venv .venv && . .venv/bin/activate
pip install -e .
sentinelle demo
```

`demo` fabrique la journée d'un serveur imaginaire, avec sept attaques cachées dans du trafic normal, puis l'analyse. Le rapport est dans `demo/rapport.html`.

### Sur de vrais journaux

```bash
sudo .venv/bin/sentinelle analyser /var/log/auth.log /var/log/nginx/access.log --html rapport.html
sudo journalctl -u ssh -o short-iso | sentinelle analyser -
sudo .venv/bin/sentinelle surveiller /var/log/auth.log
```

| Commande | Effet |
|---|---|
| `analyser` | lit un ou plusieurs journaux, `.gz` compris, et résume dans le terminal, en HTML ou en JSON |
| `surveiller` | suit les journaux en direct et annonce chaque attaque, même après une rotation |
| `demo` | fabrique une journée d'attaques et l'analyse |
| `regles` | vérifie et liste les règles |

`--echec-si high` termine avec le code 1 si une attaque sérieuse est trouvée, pour une tâche planifiée.

## Ce que Sentinelle reconnaît

25 règles d'alerte, reliées à 15 techniques [MITRE ATT&CK](https://attack.mitre.org), et 7 briques de base.

| Étape de l'attaque | Exemples |
|---|---|
| Reconnaissance | pages cachées cherchées en série, fichiers `.env` ou `.git` demandés, outils comme sqlmap ou Nikto |
| Vol d'identifiants | mots de passe testés en boucle, essai de nombreux comptes, attaque lente, attaque répartie sur de nombreuses adresses |
| Accès initial | injection SQL, XSS, lecture de fichiers, Log4Shell, **connexion réussie juste après une attaque** |
| Élévation de privilèges | sudo refusé, compte ajouté aux administrateurs |
| Persistance | compte créé après une intrusion, script exécuté dans un dossier d'envoi |

Un mot de passe refusé n'est pas une attaque. Dix en cinq minutes, puis une connexion réussie, puis un nouveau compte administrateur : voilà ce que Sentinelle relie.

## Ce que ça vaut, mesuré

Sur des données que je n'ai pas écrites, avec `python outils/mesurer.py` :

| Données | Résultat |
|---|---|
| Vrai serveur SSH exposé sur Internet ([loghub](https://github.com/logpai/loghub), 2 000 lignes) | 498 des 528 mots de passe refusés viennent d'une adresse signalée (94 %) |
| 61 462 vraies requêtes web ([Elastic](https://github.com/elastic/examples)) | aucune alerte |
| Injections SQL, 3 listes jamais regardées pendant l'écriture ([SecLists](https://github.com/danielmiessler/SecLists)) | 193 reconnues sur 215 (90 %) |
| Lecture de fichiers, 1 liste jamais regardée | 544 sur 569 (96 %) |
| XSS, 2 listes jamais regardées | 6 109 sur 6 120 (99,8 %), surtout grâce à une liste très répétitive ; 62 sur 73 (85 %) sur l'autre |

Les listes que j'ai regardées pour régler les règles donnent de 62 à 95 %. Elles contiennent beaucoup de fragments, comme le mot `update` seul : le signaler déclencherait des alertes sur des visites normales.

Vitesse : un million de lignes web en 43 secondes et 33 Mo de mémoire, sur un seul cœur.

## Fonctionnement

```mermaid
flowchart LR
    J[auth.log<br>access.log] --> L[Lecteurs<br>une ligne devient un événement]
    L --> R[Règles simples<br>est-ce suspect ?]
    R --> C[Corrélations<br>combien, en combien de temps,<br>dans quel ordre ?]
    C --> I[Incidents<br>qui, quoi, que faire ?]
    I --> S[Terminal, HTML, JSON]
```

Les règles sont au format [Sigma](https://sigmahq.io), celui des équipes de détection. Les tests vérifient chacune avec pySigma, la bibliothèque officielle. Pour ajouter les vôtres : `--regles mon-dossier/`.

```yaml
title: Connexion réussie juste après une attaque par mots de passe
correlation:
  type: temporal_ordered
  rules:
    - ssh_force_brute
    - ssh_succes_mot_de_passe
  group-by:
    - src_ip
  timespan: 10m
level: critical
```

Les choix techniques et les champs disponibles sont expliqués dans [docs/FONCTIONNEMENT.md](docs/FONCTIONNEMENT.md).

## Sentinelle lit ce qu'un attaquant a écrit

Un nom d'utilisateur ou une adresse web sont choisis par l'attaquant. L'outil se protège donc lui-même :

- un faux nom comme `root from 8.8.8.8 port 22` ne fait pas accuser quelqu'un d'autre ;
- les codes qui effacent ou recolorent un terminal sont affichés, jamais exécutés ;
- le rapport HTML ne contient aucun script et interdit tout chargement extérieur ;
- la mémoire utilisée ne grandit pas avec le nombre d'essais d'un attaquant ;
- le rapport n'est lisible que par son auteur.

## Limites

- Un attaquant devenu administrateur peut effacer les journaux. Il faut les copier sur une autre machine.
- Le contenu des formulaires (POST) n'est pas dans un journal web : une injection envoyée par là est invisible.
- Une tentative n'est pas une réussite. Un journal ne dit pas si l'injection SQL a fonctionné.
- La connexion au site est reconnue par ses codes de réponse (401 puis 302). Une application qui répond 200 à un mauvais mot de passe demande d'adapter deux règles.
- Derrière un proxy, le serveur web doit noter la vraie adresse du visiteur.
- Sentinelle signale, mais ne bloque rien. Pour bloquer : fail2ban ou CrowdSec.
- Seule une partie du format Sigma est gérée. Une règle non gérée est refusée avec une explication, jamais ignorée.

## Développer

```bash
pip install -e ".[dev]"
pytest
ruff check . && ruff format --check .
```
