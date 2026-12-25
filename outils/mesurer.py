"""Mesure Sentinelle sur des données que son auteur n'a pas écrites.

    python outils/mesurer.py

Télécharge dans cache/ de vrais journaux et des listes d'attaques publiques, sans les redistribuer.
Aucune requête n'est envoyée à un serveur visé : les attaques sont placées dans un faux journal.
"""

import sys
import time
import urllib.request
from collections import Counter, defaultdict
from pathlib import Path

from sentinelle.evenements import Bilan
from sentinelle.lecteurs import LecteurWeb, lire_tout
from sentinelle.moteur import Moteur
from sentinelle.sigma import RegleSimple, charger

GITHUB = "https://raw.githubusercontent.com/"
LISTES = GITHUB + "danielmiessler/SecLists/master/Fuzzing/"
SOURCES = {
    "ssh.log": GITHUB + "logpai/loghub/master/OpenSSH/OpenSSH_2k.log",
    "apache.log": GITHUB
    + "elastic/examples/master/Common%20Data%20Formats/apache_logs/apache_logs",
    "nginx.log": GITHUB + "elastic/examples/master/Common%20Data%20Formats/nginx_logs/nginx_logs",
    # Regardées pendant l'écriture des règles : leur score est donc flatteur.
    "vue-sqli.txt": LISTES + "Databases/SQLi/Generic-SQLi.txt",
    "vue-lfi.txt": LISTES + "LFI/LFI-Jhaddix.txt",
    "vue-xss.txt": LISTES + "XSS/robot-friendly/XSS-Jhaddix.txt",
    # Jamais regardées : c'est ce score qui compte.
    "neuve-sqli-quick.txt": LISTES + "Databases/SQLi/quick-SQLi.txt",
    "neuve-sqli-aveugle.txt": LISTES + "Databases/SQLi/Generic-BlindSQLi.fuzzdb.txt",
    "neuve-sqli-connexion.txt": LISTES + "Databases/SQLi/sqli.auth.bypass.txt",
    "neuve-lfi-suite.txt": LISTES + "LFI/LFI-LFISuite-pathtotest.txt",
    "neuve-xss-rsnake.txt": LISTES + "XSS/robot-friendly/XSS-RSNAKE.txt",
    "neuve-xss-portswigger.txt": LISTES + "XSS/robot-friendly/XSS-Cheat-Sheet-PortSwigger.txt",
}
VISEES = {"sqli": "web_injection_sql", "lfi": "web_traversee", "xss": "web_xss"}
CACHE = Path("cache")


def telecharger() -> None:
    CACHE.mkdir(exist_ok=True)
    for nom, adresse in SOURCES.items():
        if not (CACHE / nom).exists():
            with urllib.request.urlopen(adresse, timeout=60) as reponse:  # noqa: S310
                (CACHE / nom).write_bytes(reponse.read())


def liste(nom: str) -> tuple[int, int, int]:
    regles = [r for r in charger() if isinstance(r, RegleSimple) and "web" in r.sources]
    regles = [r for r in regles if r.niveau != "informational"]
    visee, total, bonne, autre = VISEES[nom.removesuffix(".txt").split("-")[1]], 0, 0, 0
    for attaque in (CACHE / nom).read_text(encoding="utf-8", errors="replace").splitlines():
        if not attaque.strip():
            continue
        total += 1
        adresse = attaque.replace("\\", "%5C").replace('"', "%22").replace(" ", "%20")
        ligne = f'192.0.2.1 - - [01/Jan/2026:00:00:00 +0000] "GET /p?x={adresse} HTTP/1.1" 200 1'
        lus = LecteurWeb().lire(ligne) or []
        trouvees = {r.nom for r in regles for e in lus if r.test(e)}
        bonne += visee in trouvees
        autre += bool(trouvees) and visee not in trouvees
    return total, bonne, autre


def main() -> int:
    telecharger()
    bilan, regles = Bilan(), charger()
    evenements = list(lire_tout([str(CACHE / "ssh.log")], bilan, 2015))
    alertes = list(Moteur(regles).analyser(evenements))
    echecs = defaultdict(int)
    for e in evenements:
        echecs[e.ip] += e.champs["action"] == "echec"
    signalees = {a.cle for a in alertes}
    couvertes = sum(n for ip, n in echecs.items() if ip in signalees)
    print("SSH, vrai serveur exposé sur Internet (loghub, 2 000 lignes)")
    print(f"  refus venant d'une adresse signalée : {couvertes}/{sum(echecs.values())}")
    print(
        f"  adresses signalées : {len(signalees)}, dont niveaux moyen et plus : "
        f"{len({a.cle for a in alertes if a.regle.niveau != 'low'})}"
    )
    reste = sorted((n for ip, n in echecs.items() if n and ip not in signalees), reverse=True)
    print(f"  adresses avec au moins un échec et non signalées : {len(reste)}, échecs : {reste}")

    print("Web, vrais visiteurs")
    for nom in ("apache.log", "nginx.log"):
        bilan, debut = Bilan(), time.perf_counter()
        alertes = Moteur(regles).analyser(lire_tout([str(CACHE / nom)], bilan))
        par_regle = Counter(a.regle.nom for a in alertes)
        duree = time.perf_counter() - debut
        print(
            f"  {nom} : {bilan.lignes} requêtes, alertes : {dict(par_regle) or 'aucune'}, "
            f"{bilan.lignes / duree:.0f} lignes par seconde"
        )

    print("Listes d'attaques publiques (SecLists)")
    for nom in SOURCES:
        if nom.startswith(("vue", "neuve")):
            total, bonne, autre = liste(nom)
            print(
                f"  {nom:26} {total:4} lignes, {bonne:4} reconnues ({bonne / total:.0%}), "
                f"{autre} par une autre règle"
            )
    return 0


if __name__ == "__main__":
    sys.exit(main())
