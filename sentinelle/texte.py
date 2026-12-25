"""Affichage dans le terminal, et mise en forme commune aux rapports."""

import unicodedata
from datetime import datetime, tzinfo

from .evenements import Bilan
from .incidents import LIBELLES, Incident

COULEURS = {"critical": "1;97;41", "high": "1;31", "medium": "33", "low": "36"}


def propre(texte: str, longueur: int = 300) -> str:
    """Rend visibles les caractères de contrôle.

    Un attaquant choisit ce qui est écrit dans le journal. Un code couleur ou un effacement d'écran
    y suffirait pour cacher ses traces à celui qui lit le rapport dans un terminal.
    """
    if len(texte) > longueur:
        texte = texte[:longueur] + "…"
    return "".join(
        c if c == " " or unicodedata.category(c)[0] not in "CZ" else f"\\x{ord(c):02x}"
        for c in texte
    )


def heure(temps: float, fuseau: tzinfo | None = None, format: str = "%d/%m/%Y %H:%M:%S") -> str:
    return datetime.fromtimestamp(temps, fuseau).strftime(format)


def nombre(n: int) -> str:
    return f"{n:,}".replace(",", "\u202f")


def pluriel(n: int, mot: str, plusieurs: str | None = None) -> str:
    return f"{nombre(n)}\u00a0{mot if n < 2 else plusieurs or mot + 's'}"


def quelques(noms: list[str], maximum: int = 5) -> str:
    texte = ", ".join(propre(n, 40) for n in noms[:maximum])
    return texte + (f" et {len(noms) - maximum} autres" if len(noms) > maximum else "")


def resume(incidents: list[Incident]) -> str:
    if not incidents:
        return "Aucune attaque reconnue."
    compte: dict[str, int] = {}
    for i in incidents:
        compte[i.niveau] = compte.get(i.niveau, 0) + 1
    mots = {
        "critical": ("intrusion probable", "intrusions probables"),
        "high": ("attaque sérieuse", "attaques sérieuses"),
        "medium": ("série de tentatives", "séries de tentatives"),
        "low": ("activité à surveiller", "activités à surveiller"),
        "informational": ("information", "informations"),
    }
    parts = [pluriel(compte[n], *mots[n]) for n in mots if n in compte]
    phrase = parts[0] if len(parts) == 1 else ", ".join(parts[:-1]) + " et " + parts[-1]
    return phrase + "."


def teinter(texte: str, niveau: str, couleur: bool) -> str:
    return f"\033[{COULEURS.get(niveau, '0')}m{texte}\033[0m" if couleur else texte


def afficher(
    incidents: list[Incident], bilan: Bilan, couleur: bool = False, fuseau: tzinfo | None = None
) -> str:
    sortie = [""]
    if bilan.debut is not None:
        sortie.append(
            f"{pluriel(bilan.lignes, 'ligne lue', 'lignes lues')}, du "
            f"{heure(bilan.debut, fuseau, '%d/%m/%Y %H:%M')} "
            f"au {heure(bilan.fin, fuseau, '%d/%m/%Y %H:%M')}"
        )
    if bilan.incomprises:
        sortie.append(
            f"Attention : {pluriel(bilan.incomprises, 'ligne')} hors format, non analysées"
        )
    sortie += [resume(incidents), ""]
    for i in incidents:
        etiquette = teinter(f" {LIBELLES[i.niveau].upper()} ", i.niveau, couleur)
        sortie.append(f"{etiquette} {propre(i.cle, 80)} : {i.verdict}")
        for a in i.alertes:
            details = pluriel(a.nombre, "événement")
            if a.comptes:
                details += f", {'comptes' if len(a.comptes) > 1 else 'compte'} : "
                details += quelques(list(a.comptes))
            sortie.append(f"    {heure(a.debut, fuseau, '%d/%m %H:%M:%S')}  {a.regle.titre}")
            sortie.append(f"                    {details}  [{', '.join(a.regle.techniques)}]")
        if i.conseils:
            sortie.append(f"    À faire : {i.conseils[0]}")
        sortie.append("")
    return "\n".join(sortie)
