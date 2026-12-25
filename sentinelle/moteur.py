"""Applique les règles aux événements, un par un, dans l'ordre du temps.

La mémoire reste bornée par le seuil de chaque règle, pas par la taille de l'attaque : pour savoir
s'il y a eu 10 échecs en 5 minutes, il suffit de garder les 10 derniers.
"""

from collections import OrderedDict, deque
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field

from .evenements import CHAMPS_IP, Evenement
from .sigma import Correlation, Regle, RegleSimple

PAUSE = 1800  # une même règle qui se tait 30 minutes ouvre ensuite une nouvelle alerte
PREUVES = 6
NOMS_MAX = 50
MENAGE = 20_000


@dataclass(slots=True)
class Alerte:
    regle: Regle
    cle: str  # à qui l'attribuer : une adresse, un compte ou un serveur
    debut: float
    fin: float
    nombre: int = 0
    preuves: list[Evenement] = field(default_factory=list)
    comptes: dict[str, None] = field(default_factory=dict)
    adresses: dict[str, None] = field(default_factory=dict)

    def ajouter(self, evenements: Iterable[Evenement], nombre: int) -> None:
        self.nombre += nombre
        for e in evenements:
            self.debut, self.fin = min(self.debut, e.temps), max(self.fin, e.temps)
            if len(self.preuves) < PREUVES and not any(e is p for p in self.preuves):
                self.preuves.append(e)
            for noms, valeur in ((self.comptes, e.champs.get("user")), (self.adresses, e.ip)):
                if valeur and valeur != "-" and len(noms) < NOMS_MAX:
                    noms[valeur] = None


@dataclass(slots=True)
class _Suivi:
    """L'état d'une corrélation pour un groupe (une adresse, par exemple)."""

    dernier: float = 0
    compte: int = 0  # événements de la série en cours, y compris avant le seuil
    recents: deque | None = None  # event_count
    valeurs: OrderedDict | None = None  # value_count : valeur -> événement
    vus: dict = field(default_factory=dict)  # temporal
    chaines: list | None = None  # temporal_ordered : (début, événements) à chaque étape


def attribuer(evenement: Evenement) -> str:
    """Une adresse si on l'a, sinon le compte et le serveur concernés."""
    if evenement.ip:
        return evenement.ip
    compte, hote = evenement.champs.get("user"), evenement.champs.get("host", "?")
    return f"{compte} sur {hote}" if compte else hote


class Moteur:
    def __init__(
        self, regles: list[Regle], a_l_ouverture: Callable[[Alerte], None] | None = None
    ) -> None:
        self.a_l_ouverture = a_l_ouverture
        self.simples: dict[str, list[RegleSimple]] = {}
        self.correlations: list[Correlation] = []
        reliees: set[str] = set()
        montrees: set[str] = set()
        for regle in regles:
            if isinstance(regle, Correlation):
                self.correlations.append(regle)
                (montrees if regle.genere else reliees).update(regle.regles)
            else:
                for source in regle.sources:
                    self.simples.setdefault(source, []).append(regle)
        # Une brique de base n'alerte pas elle-même : un mot de passe raté n'est rien.
        self.muettes = reliees - montrees
        self.muettes |= {r.nom for r in regles if r.niveau == "informational"}
        self.suivis: dict[tuple, _Suivi] = {}
        self.ouvertes: dict[tuple, Alerte] = {}
        self.lus = 0

    def analyser(self, evenements: Iterable[Evenement]) -> Iterator[Alerte]:
        """Rend chaque alerte à son ouverture ; elle se complète ensuite toute seule."""
        for evenement in evenements:
            yield from self.traiter(evenement)

    def traiter(self, evenement: Evenement) -> list[Alerte]:
        nouvelles: list[Alerte] = []
        signaux: dict[str, list[Evenement]] = {}
        for regle in self.simples.get(evenement.source, ()):
            if regle.test(evenement):
                signaux[regle.nom] = [evenement]
                if regle.nom not in self.muettes:
                    self._alerter(
                        regle,
                        attribuer(evenement),
                        [evenement],
                        1,
                        evenement.temps,
                        PAUSE,
                        nouvelles,
                    )
        if signaux:
            for correlation in self.correlations:
                for nom in correlation.regles:
                    if nom in signaux:
                        self._relier(correlation, nom, evenement, signaux, nouvelles)
        self.lus += 1
        if self.lus % MENAGE == 0:
            self._menage(evenement.temps)
        return nouvelles

    def _relier(
        self,
        c: Correlation,
        nom: str,
        evenement: Evenement,
        signaux: dict[str, list[Evenement]],
        nouvelles: list[Alerte],
    ) -> None:
        groupe = tuple(
            evenement.champs.get(c.alias.get(champ, {}).get(nom, champ)) for champ in c.par
        )
        if None in groupe:
            return
        t = evenement.temps
        suivi = self.suivis.setdefault((c.nom, groupe), _Suivi())
        if t - suivi.dernier > c.fenetre:
            suivi.compte = 0
        suivi.dernier = max(suivi.dernier, t)
        suivi.compte += 1
        preuves = getattr(self, f"_{c.type}")(c, nom, suivi, evenement, signaux[nom])
        if preuves is None:
            return
        signaux[c.nom] = preuves
        if c.nom in self.muettes:
            return
        if c.type.startswith("temporal"):
            cle, nombre = attribuer(preuves[0]), 1  # celui qui a commencé la suite d'événements
        else:
            cle, nombre = attribuer(evenement), suivi.compte
            if c.par and not set(c.par) & {"ip", *CHAMPS_IP}:
                cle = " sur ".join(groupe)  # beaucoup d'adresses contre une seule cible
        suivi.compte = 0
        self._alerter(c, cle, preuves, nombre, t, max(c.fenetre, PAUSE), nouvelles)

    # Chaque méthode rend les événements qui prouvent l'alerte, ou None.

    def _event_count(self, c, nom, suivi, evenement, origine):
        if suivi.recents is None:
            suivi.recents = deque(maxlen=c.seuil)
        suivi.recents.append(evenement)
        if len(suivi.recents) == c.seuil and evenement.temps - suivi.recents[0].temps <= c.fenetre:
            return list(suivi.recents)
        return None

    def _value_count(self, c, nom, suivi, evenement, origine):
        valeur = evenement.champs.get(c.champ)
        if valeur is None:
            return None
        if suivi.valeurs is None:
            suivi.valeurs = OrderedDict()
        suivi.valeurs[valeur] = evenement
        suivi.valeurs.move_to_end(valeur)
        if len(suivi.valeurs) > c.seuil:
            suivi.valeurs.popitem(last=False)
        plus_ancien = next(iter(suivi.valeurs.values()))
        if len(suivi.valeurs) == c.seuil and evenement.temps - plus_ancien.temps <= c.fenetre:
            return list(suivi.valeurs.values())
        return None

    def _temporal(self, c, nom, suivi, evenement, origine):
        suivi.vus[nom] = (evenement.temps, origine)
        limite = evenement.temps - c.fenetre
        if len(suivi.vus) == len(set(c.regles)) and all(t >= limite for t, _ in suivi.vus.values()):
            return [
                e for _, preuves in sorted(suivi.vus.values(), key=lambda v: v[0]) for e in preuves
            ]
        return None

    def _temporal_ordered(self, c, nom, suivi, evenement, origine):
        if suivi.chaines is None:
            suivi.chaines = [None] * len(c.regles)
        # De la fin vers le début : un même événement ne franchit pas deux étapes à la fois.
        for etape in reversed(range(len(c.regles))):
            if c.regles[etape] != nom:
                continue
            if etape == 0:
                suivi.chaines[0] = (evenement.temps, origine)
            elif (avant := suivi.chaines[etape - 1]) and (
                0 <= evenement.temps - avant[0] <= c.fenetre
            ):
                suivi.chaines[etape] = (avant[0], avant[1][-3:] + origine)
        fini = suivi.chaines[-1]
        if fini:
            suivi.chaines[-1] = None
            return fini[1]
        return None

    def _alerter(self, regle, cle, preuves, nombre, temps, pause, nouvelles) -> None:
        alerte = self.ouvertes.get((regle.nom, cle))
        if alerte is None or temps - alerte.fin > pause:
            alerte = Alerte(regle, cle, preuves[0].temps, preuves[-1].temps)
            self.ouvertes[regle.nom, cle] = alerte
            nouvelles.append(alerte)
            alerte.ajouter(preuves, nombre)
            if self.a_l_ouverture:
                self.a_l_ouverture(alerte)
        else:
            alerte.ajouter(preuves[-1:], nombre)

    def _menage(self, maintenant: float) -> None:
        """Oublie les groupes silencieux, sinon chaque adresse vue resterait en mémoire."""
        durees = {c.nom: c.fenetre for c in self.correlations}
        self.suivis = {
            k: s for k, s in self.suivis.items() if maintenant - s.dernier <= durees[k[0]]
        }
        self.ouvertes = {
            k: a
            for k, a in self.ouvertes.items()
            if maintenant - a.fin <= max(durees.get(k[0], 0), PAUSE)
        }
