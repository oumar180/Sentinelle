"""Lit des règles au format Sigma, le format commun des équipes de détection.

Seule une partie du format est gérée. Une règle qui demande autre chose est refusée avec une
explication : une règle ignorée en silence serait une attaque manquée.
Référence : https://sigmahq.io/sigma-specification/
"""

import ipaddress
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .evenements import SOURCES, Evenement

NIVEAUX = ("informational", "low", "medium", "high", "critical")
REGLES_FOURNIES = Path(__file__).parent / "regles"

Test = Callable[[Evenement], bool]


class RegleInvalide(ValueError):
    pass


@dataclass(slots=True)
class Regle:
    nom: str
    titre: str
    niveau: str
    description: str = ""
    techniques: tuple[str, ...] = ()
    faux_positifs: tuple[str, ...] = ()
    conseil: str = ""
    masquee_par: tuple[str, ...] = ()
    fichier: str = ""


@dataclass(slots=True)
class RegleSimple(Regle):
    sources: frozenset[str] = frozenset()
    test: Test = lambda _: False


@dataclass(slots=True)
class Correlation(Regle):
    type: str = ""
    regles: tuple[str, ...] = ()
    par: tuple[str, ...] = ()
    fenetre: float = 0
    seuil: int = 0
    champ: str = ""
    alias: dict[str, dict[str, str]] = field(default_factory=dict)
    genere: bool = False


# --- Valeurs ------------------------------------------------------------------------------------


def _jokers(valeur: str) -> str:
    """Traduit une valeur Sigma en expression régulière : * et ? sont des jokers, \\ les protège."""
    sortie, i = [], 0
    while i < len(valeur):
        c = valeur[i]
        if c == "\\" and i + 1 < len(valeur) and valeur[i + 1] in "*?\\":
            sortie.append(re.escape(valeur[i + 1]))
            i += 1
        else:
            sortie.append({"*": ".*", "?": "."}.get(c) or re.escape(c))
        i += 1
    return "".join(sortie)


def _comparateur(champ: str, modificateurs: list[str], valeur) -> Callable[[str], bool]:
    options = re.DOTALL
    if "re" in modificateurs:
        lettres = {"i": re.IGNORECASE, "m": re.MULTILINE, "s": re.DOTALL}
        options = 0
        for m in modificateurs:
            options |= lettres.get(m, 0)
        try:
            return re.compile(str(valeur), options).search
        except re.error as e:
            raise RegleInvalide(f"expression régulière invalide pour « {champ} » : {e}") from e
    if "cidr" in modificateurs:
        reseau = ipaddress.ip_network(str(valeur))

        def dedans(texte: str) -> bool:
            try:
                return ipaddress.ip_address(texte) in reseau
            except ValueError:
                return False

        return dedans
    for m, op in (("gte", "__ge__"), ("gt", "__gt__"), ("lte", "__le__"), ("lt", "__lt__")):
        if m in modificateurs:
            borne = float(valeur)
            return lambda t: t.isdigit() and getattr(float(t), op)(borne)
    if "cased" not in modificateurs:
        options |= re.IGNORECASE
        if "contains" in modificateurs and not set(str(valeur)) & set("*?\\"):
            cherche = str(valeur).lower()  # bien plus rapide qu'une expression régulière
            return lambda t: cherche in t.lower()
    motif = _jokers(str(valeur))
    if "contains" in modificateurs:
        return re.compile(motif, options).search
    if "startswith" in modificateurs:
        return re.compile(motif, options).match
    if "endswith" in modificateurs:
        return re.compile(f"(?:{motif})\\Z", options).search
    return re.compile(motif, options).fullmatch


CONNUS = set("contains startswith endswith re i m s all cidr gt gte lt lte cased".split())


def _champ(cle: str, valeurs) -> Test:
    nom, *modificateurs = cle.split("|")
    if inconnus := set(modificateurs) - CONNUS:
        raise RegleInvalide(f"modificateur non géré : {', '.join(sorted(inconnus))}")
    if valeurs is None:
        return lambda e: not e.champs.get(nom)
    liste = valeurs if isinstance(valeurs, list) else [valeurs]
    if not liste:
        raise RegleInvalide(f"le champ « {nom} » n'a aucune valeur")
    tests = [_comparateur(nom, modificateurs, v) for v in liste]
    assez = all if "all" in modificateurs else any

    def test(e: Evenement) -> bool:
        contenu = e.champs.get(nom)
        return contenu is not None and assez(t(contenu) for t in tests)

    return test


def _tous(tests: list[Test]) -> Test:
    return tests[0] if len(tests) == 1 else lambda e: all(t(e) for t in tests)


def _un(tests: list[Test]) -> Test:
    return tests[0] if len(tests) == 1 else lambda e: any(t(e) for t in tests)


def _selection(nom: str, contenu) -> Test:
    if isinstance(contenu, dict) and contenu:
        return _tous([_champ(cle, valeurs) for cle, valeurs in contenu.items()])
    if isinstance(contenu, list) and contenu:
        if all(isinstance(c, dict) for c in contenu):
            return _un([_selection(nom, c) for c in contenu])
        if not any(isinstance(c, dict | list) for c in contenu):  # mots-clés dans la ligne
            mots = [_comparateur(nom, ["contains"], c) for c in contenu]
            return lambda e: any(m(e.brut) for m in mots)
    raise RegleInvalide(f"sélection « {nom} » vide ou mal formée")


# --- Condition : « selection and not 1 of filtre_* » ---------------------------------------------


class _Condition:
    """Analyse récursive : « not » lie plus fort que « and », qui lie plus fort que « or »."""

    def __init__(self, texte: str, selections: dict[str, Test]) -> None:
        self.jetons = re.findall(r"[()]|[^\s()]+", texte)
        if "|" in self.jetons:
            raise RegleInvalide("l'ancienne agrégation « | count() » est remplacée par correlation")
        self.selections, self.i, self.texte = selections, 0, texte

    def _voir(self) -> str:
        return self.jetons[self.i].lower() if self.i < len(self.jetons) else ""

    def _prendre(self) -> str:
        if self.i >= len(self.jetons):
            raise RegleInvalide(f"condition incomplète : « {self.texte} »")
        self.i += 1
        return self.jetons[self.i - 1]

    def analyser(self) -> Test:
        test = self._ou()
        if self.i != len(self.jetons):
            raise RegleInvalide(f"condition mal formée : « {self.texte} »")
        return test

    def _ou(self) -> Test:
        tests = [self._et()]
        while self._voir() == "or":
            self.i += 1
            tests.append(self._et())
        return _un(tests)

    def _et(self) -> Test:
        tests = [self._non()]
        while self._voir() == "and":
            self.i += 1
            tests.append(self._non())
        return _tous(tests)

    def _non(self) -> Test:
        if self._voir() == "not":
            self.i += 1
            test = self._non()
            return lambda e: not test(e)
        jeton = self._prendre()
        if jeton == "(":
            test = self._ou()
            if self._prendre() != ")":
                raise RegleInvalide(f"parenthèse non fermée : « {self.texte} »")
            return test
        if jeton.lower() in ("1", "all") and self._voir() == "of":
            self.i += 1
            motif = self._prendre()
            if motif.lower() == "them":
                motif = "*"
                noms = [n for n in self.selections if not n.startswith("_")]
            else:
                noms = [n for n in self.selections if re.fullmatch(_jokers(motif), n)]
            if not noms:
                raise RegleInvalide(f"aucune sélection ne correspond à « {motif} »")
            return (_un if jeton == "1" else _tous)([self.selections[n] for n in noms])
        if jeton not in self.selections:
            raise RegleInvalide(f"sélection inconnue dans la condition : « {jeton} »")
        return self.selections[jeton]


# --- Règles --------------------------------------------------------------------------------------


def _commun(doc: dict, fichier: str) -> dict:
    for cle in ("title", "level"):
        if not doc.get(cle):
            raise RegleInvalide(f"il manque « {cle} »")
    if doc["level"] not in NIVEAUX:
        raise RegleInvalide(f"niveau inconnu : {doc['level']}")
    nom = doc.get("name") or doc.get("id")
    if not nom:
        raise RegleInvalide("il manque « name » ou « id »")
    techniques = tuple(
        t.removeprefix("attack.").upper()
        for t in doc.get("tags") or ()
        if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t)
    )
    return {
        "nom": str(nom),
        "titre": str(doc["title"]),
        "niveau": doc["level"],
        "description": str(doc.get("description") or "").strip(),
        "techniques": techniques,
        "faux_positifs": tuple(doc.get("falsepositives") or ()),
        "conseil": str(doc.get("conseil") or "").strip(),
        "masquee_par": tuple(doc.get("masquee-par") or ()),
        "fichier": fichier,
    }


def _simple(doc: dict, fichier: str) -> RegleSimple:
    demande = {
        k: v
        for k, v in (doc.get("logsource") or {}).items()
        if k in ("product", "category", "service")
    }
    sources = frozenset(
        nom for nom, offre in SOURCES.items() if all(offre.get(k) == v for k, v in demande.items())
    )
    if not demande or not sources:
        raise RegleInvalide(f"aucun journal connu ne correspond à « logsource: {demande} »")
    detection = dict(doc.get("detection") or {})
    condition = detection.pop("condition", None)
    if not isinstance(condition, str):
        raise RegleInvalide("il manque une « condition » unique")
    if "timeframe" in detection:
        raise RegleInvalide("« timeframe » n'est pas géré : utiliser une corrélation")
    selections = {nom: _selection(nom, c) for nom, c in detection.items()}
    test = _Condition(condition, selections).analyser()
    return RegleSimple(**_commun(doc, fichier), sources=sources, test=test)


DUREE = re.compile(r"(\d+)([smhd])")
TYPES = ("event_count", "value_count", "temporal", "temporal_ordered")


def _correlation(doc: dict, fichier: str) -> Correlation:
    c = doc["correlation"]
    if c.get("type") not in TYPES:
        raise RegleInvalide(f"type de corrélation non géré : {c.get('type')}")
    duree = DUREE.fullmatch(str(c.get("timespan")))
    if not duree:
        raise RegleInvalide("« timespan » attendu, par exemple 5m")
    regles = c.get("rules") or []
    regles = tuple([regles] if isinstance(regles, str) else regles)
    condition = dict(c.get("condition") or {})
    champ = str(condition.pop("field", ""))
    compte = c["type"] in ("event_count", "value_count")
    if condition.keys() - {"gte", "gt"} or len(condition) > 1:
        raise RegleInvalide("seules les conditions « gte » et « gt » sont gérées")
    if compte and not condition:
        raise RegleInvalide("il manque un seuil dans « condition »")
    if not compte and condition:
        raise RegleInvalide("une corrélation temporelle ne prend pas de seuil ici")
    if c["type"] == "value_count" and not champ:
        raise RegleInvalide("value_count demande « condition.field »")
    if not regles or (not compte and len(regles) < 2):
        raise RegleInvalide("il manque des règles à relier")
    seuil = int(condition["gte"]) if "gte" in condition else int(condition.get("gt", 0)) + 1
    par = c.get("group-by") or []
    return Correlation(
        **_commun(doc, fichier),
        type=c["type"],
        regles=regles,
        par=tuple([par] if isinstance(par, str) else par),
        fenetre=int(duree[1]) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[duree[2]],
        seuil=max(seuil, 1),
        champ=champ,
        alias=c.get("aliases") or {},
        genere=bool(c.get("generate", False)),
    )


def lire_regle(texte: str, fichier: str = "") -> list[Regle]:
    try:
        documents = [d for d in yaml.safe_load_all(texte) if d]
        if not all(isinstance(d, dict) for d in documents):
            raise RegleInvalide("ce n'est pas une règle Sigma")
        return [(_correlation if "correlation" in d else _simple)(d, fichier) for d in documents]
    except RegleInvalide as e:
        raise RegleInvalide(f"{fichier or 'règle'} : {e}") from e
    except (yaml.YAMLError, ValueError, TypeError, AttributeError, KeyError) as e:
        raise RegleInvalide(f"{fichier or 'règle'} : illisible ({e})") from e


def _ordonner(regles: dict[str, Regle]) -> list[Regle]:
    """Une corrélation passe après les règles qu'elle relie, et une boucle est refusée."""
    faites: dict[str, Regle] = {}
    en_cours: set[str] = set()

    def visiter(nom: str, depuis: str) -> None:
        if nom in faites:
            return
        if nom not in regles:
            raise RegleInvalide(f"{depuis} : règle inconnue « {nom} »")
        if nom in en_cours:
            raise RegleInvalide(f"{nom} : corrélations en boucle")
        en_cours.add(nom)
        for autre in getattr(regles[nom], "regles", ()):
            visiter(autre, nom)
        faites[nom] = regles[nom]

    for nom in regles:
        visiter(nom, nom)
    return list(faites.values())


def charger(dossiers: Iterable[Path] = (REGLES_FOURNIES,)) -> list[Regle]:
    regles: dict[str, Regle] = {}
    for dossier in dossiers:
        fichiers = [dossier] if dossier.is_file() else sorted(dossier.rglob("*.y*ml"))
        if not fichiers:
            raise RegleInvalide(f"{dossier} : aucune règle trouvée")
        for fichier in fichiers:
            for regle in lire_regle(fichier.read_text(encoding="utf-8"), fichier.name):
                if regle.nom in regles:
                    raise RegleInvalide(f"{fichier.name} : le nom « {regle.nom} » existe déjà")
                regles[regle.nom] = regle
    return _ordonner(regles)
