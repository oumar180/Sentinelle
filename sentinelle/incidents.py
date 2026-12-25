"""Regroupe les alertes par attaquant : on traite un incident, pas une liste d'alertes."""

from collections.abc import Iterable
from dataclasses import dataclass, field

from .attack import TACTIQUES, TECHNIQUES
from .moteur import Alerte
from .sigma import NIVEAUX

SUITE = 3600  # secondes pendant lesquelles un geste sur le compte volé suit encore l'intrusion

LIBELLES = {
    "critical": "Critique",
    "high": "Élevé",
    "medium": "Moyen",
    "low": "Faible",
    "informational": "Information",
}
VERDICTS = {
    "critical": "Intrusion probable",
    "high": "Attaque sérieuse",
    "medium": "Tentatives d'attaque",
    "low": "À surveiller",
    "informational": "Pour information",
}


@dataclass(slots=True)
class Incident:
    cle: str
    alertes: list[Alerte] = field(default_factory=list)

    @property
    def niveau(self) -> str:
        return max((a.regle.niveau for a in self.alertes), key=NIVEAUX.index)

    @property
    def verdict(self) -> str:
        return VERDICTS[self.niveau]

    @property
    def debut(self) -> float:
        return min(a.debut for a in self.alertes)

    @property
    def fin(self) -> float:
        return max(a.fin for a in self.alertes)

    @property
    def comptes(self) -> list[str]:
        return list(dict.fromkeys(c for a in self.alertes for c in a.comptes))

    @property
    def techniques(self) -> list[str]:
        return list(dict.fromkeys(t for a in self.alertes for t in a.regle.techniques))

    @property
    def tactiques(self) -> list[str]:
        vues = {TECHNIQUES[t][1] for t in self.techniques if t in TECHNIQUES}
        return [nom for cle, nom in TACTIQUES.items() if cle in vues]

    @property
    def conseils(self) -> list[str]:
        """Le plus urgent d'abord, sans répétition."""
        ordre = sorted(self.alertes, key=lambda a: -NIVEAUX.index(a.regle.niveau))
        return list(dict.fromkeys(a.regle.conseil for a in ordre if a.regle.conseil))


def _rattacher(incidents: dict[str, Incident]) -> None:
    """Le journal ne dit pas d'où vient une création de compte : le compte lui-même fait le lien."""
    intrusions = [i for i in incidents.values() if i.niveau == "critical"]
    for cle, incident in list(incidents.items()):
        if any(a.adresses for a in incident.alertes):
            continue  # l'incident a sa propre origine
        hote = incident.alertes[0].preuves[0].champs.get("host")
        for intrusion in intrusions:
            hotes = {p.champs.get("host") for a in intrusion.alertes for p in a.preuves}
            if (
                hote in hotes
                and set(incident.comptes) & set(intrusion.comptes)
                and intrusion.debut <= incident.debut <= intrusion.fin + SUITE
            ):
                intrusion.alertes += incidents.pop(cle).alertes
                break


def regrouper(alertes: Iterable[Alerte], niveau_mini: str = "low") -> list[Incident]:
    incidents: dict[str, Incident] = {}
    for alerte in alertes:
        if NIVEAUX.index(alerte.regle.niveau) >= NIVEAUX.index(niveau_mini):
            incidents.setdefault(alerte.cle, Incident(alerte.cle)).alertes.append(alerte)
    _rattacher(incidents)
    for incident in incidents.values():
        noms = {a.regle.nom for a in incident.alertes}
        incident.alertes = [a for a in incident.alertes if not noms & set(a.regle.masquee_par)]
        incident.alertes.sort(key=lambda a: (a.debut, NIVEAUX.index(a.regle.niveau)))
    return sorted(
        incidents.values(),
        key=lambda i: (-NIVEAUX.index(i.niveau), -len({a.regle.nom for a in i.alertes}), i.debut),
    )
