"""Petites aides : écrire une ligne de journal, la passer dans l'outil, lire les alertes."""

from datetime import UTC, datetime, timedelta

from sentinelle.lecteurs import LecteurSysteme, LecteurWeb
from sentinelle.moteur import Moteur
from sentinelle.sigma import charger, lire_regle

DEPART = datetime(2026, 3, 2, 8, 0, tzinfo=UTC)
ATTAQUANT, AUTRE = "203.0.113.9", "198.51.100.7"
systeme = LecteurSysteme(datetime(2026, 12, 25), UTC)
web = LecteurWeb()


def syslog(message, s=0, programme="sshd", hote="srv"):
    t = DEPART + timedelta(seconds=s)
    return systeme.lire(f"{t.isoformat()} {hote} {programme}[42]: {message}")


def echec(s=0, user="root", ip=ATTAQUANT):
    return syslog(f"Failed password for {user} from {ip} port 4242 ssh2", s)


def succes(s=0, user="root", ip=ATTAQUANT, methode="password"):
    return syslog(f"Accepted {methode} for {user} from {ip} port 4242 ssh2", s)


def requete(cible, s=0, code=200, methode="GET", ip=ATTAQUANT, agent="Mozilla/5.0"):
    t = (DEPART + timedelta(seconds=s)).strftime("%d/%b/%Y:%H:%M:%S +0000")
    return web.lire(f'{ip} - - [{t}] "{methode} {cible} HTTP/1.1" {code} 12 "-" "{agent}"')


def alertes(*groupes, regles=None):
    evenements = [e for groupe in groupes for e in groupe]
    return list(Moteur(regles or charger()).analyser(evenements))


def noms(*groupes):
    return {a.regle.nom for a in alertes(*groupes)}


def regle(detection, extra=""):
    texte = f"title: t\nname: essai\nlevel: high\nlogsource:\n  category: webserver\n{extra}"
    return lire_regle(texte + "detection:\n" + detection)[0]
