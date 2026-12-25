"""Commandes : analyser, surveiller, demo, regles."""

import argparse
import os
import sys
import time
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from . import __version__
from .evenements import Bilan
from .incidents import LIBELLES, regrouper
from .lecteurs import LONGUEUR_MAX, FormatInconnu, choisir_lecteur, lire_tout
from .moteur import Alerte, Moteur
from .rapport import en_html, en_json
from .sigma import NIVEAUX, REGLES_FOURNIES, RegleInvalide, charger
from .simulateur import Simulateur
from .texte import afficher, heure, pluriel, propre, quelques, teinter


def _regles(args) -> list:
    dossiers = [] if args.sans_regles_fournies else [REGLES_FOURNIES]
    return charger([*dossiers, *(Path(d) for d in args.regles)])


def _ecrire_prive(chemin: str, contenu: str) -> None:
    """Un rapport contient des données personnelles : seul son auteur peut le lire."""
    descripteur = os.open(chemin, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descripteur, "w", encoding="utf-8") as fichier:
        os.fchmod(descripteur, 0o600)  # le fichier existait peut-être déjà, plus ouvert
        fichier.write(contenu)


def analyser(args) -> int:
    bilan = Bilan()
    evenements = lire_tout(args.fichiers, bilan, args.annee, args.fuseau)
    alertes = list(Moteur(_regles(args)).analyser(evenements))
    incidents = regrouper(alertes, args.niveau)
    if args.json == "-":
        print(en_json(incidents, bilan))
    else:
        print(afficher(incidents, bilan, sys.stdout.isatty(), args.fuseau))
    if args.json and args.json != "-":
        _ecrire_prive(args.json, en_json(incidents, bilan))
    if args.html:
        _ecrire_prive(args.html, en_html(incidents, bilan, args.fuseau))
        print(f"Rapport écrit dans {args.html}", file=sys.stderr)
    if args.echec_si and any(
        NIVEAUX.index(i.niveau) >= NIVEAUX.index(args.echec_si) for i in incidents
    ):
        return 1
    return 0


def _suivre(chemins: list[str], attente: float = 1.0) -> Iterator[tuple[str, str]]:
    """Comme « tail -F » : rend les nouvelles lignes, et suit le fichier quand il est remplacé."""
    ouverts = {}
    for chemin in chemins:
        flux = open(chemin, "rb")  # noqa: SIM115
        flux.seek(0, os.SEEK_END)
        ouverts[chemin] = flux
    restes = dict.fromkeys(chemins, b"")
    while True:
        calme = True
        for chemin, flux in ouverts.items():
            while morceau := flux.readline(LONGUEUR_MAX):
                calme = False
                restes[chemin] += morceau
                if morceau.endswith(b"\n") or len(restes[chemin]) >= LONGUEUR_MAX:
                    yield chemin, restes[chemin].rstrip(b"\r\n").decode("utf-8", "replace")
                    restes[chemin] = b""
            try:
                etat = os.stat(chemin)
            except FileNotFoundError:
                continue  # entre deux fichiers, pendant une rotation
            if etat.st_ino != os.fstat(flux.fileno()).st_ino:
                flux.close()
                ouverts[chemin], restes[chemin] = open(chemin, "rb"), b""  # noqa: SIM115
            elif etat.st_size < flux.tell():
                flux.seek(0)
        if calme:
            time.sleep(attente)


def surveiller(args) -> int:
    couleur = sys.stdout.isatty()

    def annoncer(alerte: Alerte) -> None:
        regle = alerte.regle
        if NIVEAUX.index(regle.niveau) < NIVEAUX.index(args.niveau):
            return
        etiquette = teinter(f" {LIBELLES[regle.niveau].upper()} ", regle.niveau, couleur)
        comptes = f" (compte : {quelques(list(alerte.comptes), 3)})" if alerte.comptes else ""
        quand = heure(alerte.fin, args.fuseau, "%H:%M:%S")
        print(f"{quand} {etiquette} {propre(alerte.cle, 80)} : {regle.titre}{comptes}", flush=True)

    moteur = Moteur(_regles(args), annoncer)
    lecteurs = {}
    print(f"Je surveille {', '.join(args.fichiers)}. Ctrl + C pour arrêter.", flush=True)
    try:
        for chemin, ligne in _suivre(args.fichiers):
            lecteur = lecteurs.get(chemin) or choisir_lecteur([ligne], datetime.now(), args.fuseau)
            if ligne and lecteur:
                lecteurs[chemin] = lecteur
                if hasattr(lecteur, "reference"):
                    lecteur.reference = datetime.now()
                for evenement in lecteur.lire(ligne) or ():
                    moteur.traiter(evenement)
    except KeyboardInterrupt:
        print("\nSurveillance arrêtée.")
    return 0


def demo(args) -> int:
    dossier = Path(args.dossier)
    fichiers = Simulateur(args.graine).journee().ecrire(dossier)
    print(f"Une journée fictive a été écrite dans {dossier}/")
    args.fichiers, args.html, args.json = fichiers, str(dossier / "rapport.html"), None
    args.annee, args.echec_si = None, None
    args.fuseau = args.fuseau or UTC
    return analyser(args)


def regles(args) -> int:
    toutes = _regles(args)
    for niveau in reversed(NIVEAUX):
        groupe = [r for r in toutes if r.niveau == niveau]
        if groupe:
            titre = (
                "Briques de base, sans alerte" if niveau == "informational" else LIBELLES[niveau]
            )
            print(f"\n{titre}")
            for r in groupe:
                print(f"  {r.nom:30} {r.titre}  {', '.join(r.techniques)}".rstrip())
    print(f"\n{pluriel(len(toutes), 'règle valide', 'règles valides')}")
    return 0


def _fuseau(nom: str) -> ZoneInfo:
    try:
        return ZoneInfo(nom)
    except (ZoneInfoNotFoundError, ValueError, OSError) as e:
        raise argparse.ArgumentTypeError(f"fuseau inconnu : {nom} (exemple : Europe/Paris)") from e


def _parseur() -> argparse.ArgumentParser:
    commun = argparse.ArgumentParser(add_help=False)
    commun.add_argument("--regles", action="append", default=[], metavar="CHEMIN",
                        help="ajoute un fichier ou un dossier de règles Sigma")  # fmt: skip
    commun.add_argument("--sans-regles-fournies", action="store_true",
                        help="n'utilise que les règles ajoutées avec --regles")  # fmt: skip
    commun.add_argument("--niveau", choices=NIVEAUX[1:], default="low",
                        help="niveau minimal à montrer (low par défaut)")  # fmt: skip
    commun.add_argument("--fuseau", type=_fuseau, metavar="ZONE",
                        help="fuseau du serveur, par exemple Europe/Paris")  # fmt: skip

    p = argparse.ArgumentParser(
        prog="sentinelle",
        description="Détecte les attaques dans les journaux SSH et web d'un serveur.",
    )
    p.add_argument("--version", action="version", version=__version__)
    sous = p.add_subparsers(dest="commande", required=True, metavar="COMMANDE")

    a = sous.add_parser("analyser", parents=[commun], help="lit des journaux et fait un rapport")
    a.add_argument(
        "fichiers", nargs="+", metavar="JOURNAL", help="fichier, .gz accepté, ou - pour l'entrée"
    )
    a.add_argument("--html", metavar="FICHIER", help="écrit un rapport à ouvrir dans un navigateur")
    a.add_argument(
        "--json", metavar="FICHIER", help="écrit un rapport pour un programme (- : affiche)"
    )
    a.add_argument("--annee", type=int, help="année du journal, si elle n'y est pas écrite")
    a.add_argument("--echec-si", choices=NIVEAUX[1:], metavar="NIVEAU",
                   help="termine avec le code 1 si un incident atteint ce niveau")  # fmt: skip
    a.set_defaults(action=analyser)

    s = sous.add_parser("surveiller", parents=[commun], help="suit des journaux en direct")
    s.add_argument("fichiers", nargs="+", metavar="JOURNAL")
    s.set_defaults(action=surveiller)

    d = sous.add_parser(
        "demo", parents=[commun], help="fabrique une journée d'attaques et l'analyse"
    )
    d.add_argument("--dossier", default="demo")
    d.add_argument("--graine", type=int, default=1, help="change le hasard")
    d.set_defaults(action=demo)

    r = sous.add_parser("regles", parents=[commun], help="vérifie et liste les règles")
    r.set_defaults(action=regles)
    return p


def main(arguments: list[str] | None = None) -> int:
    args = _parseur().parse_args(arguments)
    try:
        return args.action(args)
    except (RegleInvalide, FormatInconnu) as e:
        print(f"Erreur : {e}", file=sys.stderr)
    except PermissionError as e:
        print(f"Erreur : lecture refusée pour {e.filename}. Essayer avec sudo.", file=sys.stderr)
    except OSError as e:
        print(f"Erreur : {e.filename or ''} {e.strerror or e}".strip(), file=sys.stderr)
    except KeyboardInterrupt:
        print("Arrêté.", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
