"""Transforme des lignes de journal en événements.

Tout ce qui est lu ici a pu être écrit par un attaquant : un nom d'utilisateur, une adresse web, un
navigateur annoncé. Rien n'est supposé bien formé, et une ligne trompeuse ne doit pas changer
l'adresse accusée.
"""

import gzip
import heapq
import re
import sys
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime, timedelta, tzinfo
from functools import lru_cache
from pathlib import Path
from urllib.parse import unquote

from .evenements import Bilan, Evenement

LONGUEUR_MAX = 16_384  # nginx et Apache refusent une adresse de plus de 8 Ko
REPETITIONS_MAX = 1_000
TAMPON = 10_000  # un serveur web écrit à la fin de la requête : les heures ne se suivent pas


class FormatInconnu(ValueError):
    pass


# --- Journal système : sshd, sudo, gestion des comptes ---------------------------------------

SYSLOG = re.compile(
    r"(?:(?P<iso>\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)?)"
    r"|(?P<mois>[A-Z][a-z]{2}) +(?P<jour>\d{1,2}) (?P<heure>\d\d:\d\d:\d\d)) "
    r"(?P<hote>\S+) (?P<programme>[^\s\[:]+)(?:\[\d+\])?: ?(?P<message>.*)",
    re.DOTALL,
)
MOIS = {m: i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}

# Le nom d'utilisateur est choisi par l'attaquant : il peut contenir « from 1.2.3.4 port 22 ».
# On lit donc tout le nom (.*) et on ne croit que la DERNIÈRE adresse, écrite par sshd.
FIN_SSH = r" from (?P<ip>[0-9a-fA-F:.]+(?:%\w+)?)(?: port (?P<port>\d+))?(?: ssh2?)?"
SSH = [
    (
        "echec",
        re.compile(
            r"Failed (?P<methode>password|keyboard-interactive/pam|publickey) for "
            r"(?P<inconnu>invalid user )?(?P<user>.*)" + FIN_SSH + r"(?:: .*)?$"
        ),
    ),
    (
        "succes",
        re.compile(r"Accepted (?P<methode>\S+) for (?P<user>.*)" + FIN_SSH + r"(?:: .*)?$"),
    ),
    ("inconnu", re.compile(r"Invalid user (?P<user>.*)" + FIN_SSH + r"$")),
    (
        "abandon",
        re.compile(
            r"(?:Connection (?:closed|reset) by|Disconnected from) "
            r"(?:authenticating|invalid) user (?P<user>.*) "
            r"(?P<ip>[0-9a-fA-F:.]+) port (?P<port>\d+) \[preauth\]$"
        ),
    ),
]
REPETE = re.compile(r"message repeated (\d+) times: \[ (.*)\]$")

SUDO_ECHEC = re.compile(r"\s*(?P<user>\S+) : (?:\d+ incorrect password attempts?)")
SUDO_REFUS = re.compile(r"\s*(?P<user>\S+) : user NOT in sudoers")
SUDO_COMMANDE = re.compile(r"\s*(?P<user>\S+) : .*?USER=(?P<cible>\S+) ; COMMAND=(?P<commande>.*)")
COMPTE_CREE = re.compile(r"new user: name=(?P<user>[^,]+), UID=(?P<uid>\d+)")
AJOUT_GROUPE = re.compile(r"add '(?P<user>[^']+)' to group '(?P<groupe>[^']+)'$")
AJOUT_GPASSWD = re.compile(r"user (?P<user>\S+) added by \S+ to group (?P<groupe>\S+)$")

COMPTES = {"useradd", "usermod", "gpasswd", "adduser"}


def _champs(motif: re.Match, action: str) -> dict[str, str]:
    champs = {k: v for k, v in motif.groupdict().items() if v}
    if "ip" in champs:
        champs["src_ip"] = champs.pop("ip")
    champs["action"] = action
    return champs


def _systeme(programme: str, message: str) -> tuple[str, dict[str, str]] | None:
    # Depuis OpenSSH 9.8, les connexions sont notées par « sshd-session ».
    if programme in ("sshd", "sshd-session"):
        for action, motif in SSH:
            if trouve := motif.match(message):
                return "sshd", _champs(trouve, action)
    elif programme == "sudo":
        if trouve := SUDO_REFUS.match(message):
            return "sudo", _champs(trouve, "sudo_refuse")
        if trouve := SUDO_ECHEC.match(message):
            return "sudo", _champs(trouve, "sudo_echec")
        if trouve := SUDO_COMMANDE.match(message):
            return "sudo", _champs(trouve, "sudo")
    elif programme in COMPTES:
        if trouve := COMPTE_CREE.match(message):
            return "auth", _champs(trouve, "compte_cree")
        if trouve := AJOUT_GROUPE.match(message) or AJOUT_GPASSWD.match(message):
            return "auth", _champs(trouve, "ajout_groupe")
    return None


class LecteurSysteme:
    nom = "journal système"

    def __init__(self, reference: datetime, fuseau: tzinfo | None) -> None:
        self.reference = reference
        self.fuseau = fuseau

    def _temps(self, m: re.Match) -> float:
        if iso := m["iso"]:
            date = datetime.fromisoformat(iso.replace(",", "."))
        else:
            # Ce format n'écrit pas l'année : c'est la plus récente qui ne soit pas dans le futur.
            h, mn, s = map(int, m["heure"].split(":"))
            annee = self.reference.year
            while True:
                try:
                    date = datetime(annee, MOIS[m["mois"]], int(m["jour"]), h, mn, min(s, 59))
                    if date <= self.reference.replace(tzinfo=None) + timedelta(days=1):
                        break
                except ValueError:  # 29 février d'une année non bissextile
                    if annee < self.reference.year - 8:
                        raise
                annee -= 1
        if date.tzinfo is None:
            date = date.replace(tzinfo=self.fuseau) if self.fuseau else date.astimezone()
        return date.timestamp()

    def lire(self, ligne: str) -> list[Evenement] | None:
        """None : ligne incomprise. Liste vide : comprise, mais rien à surveiller."""
        m = SYSLOG.match(ligne)
        if not m:
            return None
        message, fois = m["message"], 1
        if repete := REPETE.match(message):
            fois, message = min(int(repete[1][:6]), REPETITIONS_MAX), repete[2]
        lu = _systeme(m["programme"], message)
        if lu is None:
            return []
        try:
            temps = self._temps(m)
        except (ValueError, KeyError, OverflowError):
            return None
        source, champs = lu
        champs["host"] = m["hote"]
        return [Evenement(temps, source, champs, ligne) for _ in range(fois)]


# --- Journal web : format « combined » de nginx et Apache --------------------------------------

WEB = re.compile(
    r"(?P<ip>\S+) \S+ (?P<user>.*?) \[(?P<date>\d\d/\w{3}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4})\] "
    r'"(?P<requete>(?:[^"\\]|\\.)*)" (?P<code>\d{3}) (?P<taille>\d+|-)'
    r'(?: "(?P<referer>(?:[^"\\]|\\.)*)" "(?P<agent>(?:[^"\\]|\\.)*)")?'
)
REQUETE = re.compile(r"(?P<methode>[A-Za-z]{2,20}) (?P<cible>.*?)(?: HTTP/[\d.]+)?$", re.DOTALL)
UNICODE_IIS = re.compile(r"%u([0-9a-fA-F]{4})")


@lru_cache(maxsize=4096)
def _date_web(texte: str) -> float:
    jour, mois, reste = texte.split("/", 2)
    annee, h, mn, s = reste[:13].split(":")
    signe = -1 if reste[14] == "-" else 1
    decalage = signe * (int(reste[15:17]) * 3600 + int(reste[17:19]) * 60)
    date = datetime(int(annee), MOIS[mois], int(jour), int(h), int(mn), min(int(s), 59), tzinfo=UTC)
    return date.timestamp() - decalage


def normaliser(texte: str) -> str:
    """Enlève les déguisements courants, pour qu'une règle n'ait pas à les prévoir tous.

    « %2527 » devient « ' » (double encodage) et « UNION/**/SELECT » devient « UNION SELECT ».
    """
    if "%" in texte:
        for _ in range(3):
            clair = UNICODE_IIS.sub(lambda m: chr(int(m[1], 16)), unquote(texte, errors="replace"))
            if clair == texte:
                break
            texte = clair
    if "/*" in texte:
        texte = re.sub(r"/\*[^*]{0,200}\*/", " ", texte)
    return texte


class LecteurWeb:
    nom = "journal web"

    def lire(self, ligne: str) -> list[Evenement] | None:
        m = WEB.match(ligne)
        if not m:
            return None
        try:
            temps = _date_web(m["date"])
        except (ValueError, KeyError, IndexError):
            return None
        champs = {"c-ip": m["ip"], "sc-status": m["code"]}
        if m["agent"]:
            champs["cs-user-agent"] = normaliser(m["agent"])
        if m["referer"]:
            champs["cs-referer"] = normaliser(m["referer"])
        if requete := REQUETE.match(m["requete"]):
            chemin, _, question = requete["cible"].partition("?")
            chemin, question = normaliser(chemin), normaliser(question.replace("+", " "))
            champs["cs-method"] = requete["methode"].upper()
            champs["cs-uri-stem"] = chemin
            champs["cs-uri-query"] = question
            champs["cs-uri"] = f"{chemin}?{question}" if question else chemin
        return [Evenement(temps, "web", champs, ligne)]


# --- Fichiers ----------------------------------------------------------------------------------


def choisir_lecteur(
    echantillon: list[str], reference: datetime, fuseau: tzinfo | None
) -> LecteurSysteme | LecteurWeb | None:
    if not echantillon:
        return LecteurWeb()
    for lecteur in (LecteurWeb(), LecteurSysteme(reference, fuseau)):
        if sum(lecteur.lire(ligne) is not None for ligne in echantillon) * 2 >= len(echantillon):
            return lecteur
    return None


def _lignes(flux) -> Iterator[str]:
    """Lit sans jamais garder une ligne démesurée en mémoire."""
    while morceau := flux.readline(LONGUEUR_MAX):
        entiere = morceau.endswith(b"\n")
        yield morceau.rstrip(b"\r\n").decode("utf-8", errors="replace")
        while not entiere and (suite := flux.readline(LONGUEUR_MAX)):
            entiere = suite.endswith(b"\n")


def _dans_l_ordre(evenements: Iterable[Evenement]) -> Iterator[Evenement]:
    """Remet dans l'ordre un journal presque trié, avec une mémoire bornée."""
    tas: list[tuple[float, int, Evenement]] = []
    for rang, evenement in enumerate(evenements):
        heapq.heappush(tas, (evenement.temps, rang, evenement))
        if len(tas) > TAMPON:
            yield heapq.heappop(tas)[2]
    while tas:
        yield heapq.heappop(tas)[2]


def lire_fichier(
    chemin: str, bilan: Bilan, annee: int | None = None, fuseau: tzinfo | None = None
) -> Iterator[Evenement]:
    if chemin == "-":
        nom, flux, modifie = "entrée standard", sys.stdin.buffer, datetime.now()
    else:
        fichier = Path(chemin)
        nom, modifie = fichier.name, datetime.fromtimestamp(fichier.stat().st_mtime)
        flux = gzip.open(fichier, "rb") if fichier.suffix == ".gz" else fichier.open("rb")
    reference = datetime(annee, 12, 31) if annee else modifie
    with flux:
        lignes = _lignes(flux)
        debut: list[str] = []
        for ligne in lignes:
            debut.append(ligne)
            if sum(1 for d in debut if d) >= 50 or len(debut) >= 500:
                break
        lecteur = choisir_lecteur([d for d in debut if d], reference, fuseau)
        if lecteur is None:
            raise FormatInconnu(
                f"{nom} : format non reconnu. Sentinelle lit auth.log, journalctl -o short-iso, "
                "et les journaux d'accès nginx ou Apache."
            )
        bilan.fichiers[nom] = lecteur.nom

        def evenements() -> Iterator[Evenement]:
            numero = 0
            for paquet in (debut, lignes):
                for ligne in paquet:
                    numero += 1
                    if not ligne:
                        continue
                    bilan.lignes += 1
                    lus = lecteur.lire(ligne)
                    if lus is None:
                        bilan.incomprises += 1
                    elif not lus:
                        bilan.ignorees += 1
                    else:
                        for evenement in lus:
                            evenement.fichier, evenement.ligne = nom, numero
                            bilan.evenements += 1
                            bilan.noter(evenement.temps)
                            yield evenement

        yield from _dans_l_ordre(evenements())


def lire_tout(
    chemins: list[str], bilan: Bilan, annee: int | None = None, fuseau: tzinfo | None = None
) -> Iterator[Evenement]:
    """Fusionne plusieurs journaux dans l'ordre du temps : une attaque passe de l'un à l'autre."""
    return heapq.merge(
        *(lire_fichier(c, bilan, annee, fuseau) for c in chemins), key=lambda e: e.temps
    )
