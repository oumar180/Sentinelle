import re
import time

import pytest
from sigma.collection import SigmaCollection

from sentinelle.attack import TECHNIQUES
from sentinelle.sigma import REGLES_FOURNIES, Correlation, RegleInvalide, charger, lire_regle

from .outils import regle, requete


def vrai(detection, cible="/a?q=1", **options):
    return regle(detection).test(requete(cible, **options)[0])


def test_champs_et_modificateurs():
    assert vrai("  s:\n    cs-method: get\n  condition: s")  # sans tenir compte des majuscules
    assert not vrai("  s:\n    cs-method|cased: get\n  condition: s")
    assert vrai("  s:\n    cs-uri-stem: /adm*\n  condition: s", "/admin")
    assert not vrai("  s:\n    cs-uri-stem: /adm\n  condition: s", "/admin")
    assert vrai("  s:\n    cs-uri|contains|all: [dmi, '=']\n  condition: s", "/admin?a=1")
    assert not vrai("  s:\n    cs-uri|contains|all: [dmi, zz]\n  condition: s", "/admin?a=1")
    assert vrai("  s:\n    cs-uri-stem|endswith: .php\n  condition: s", "/a.PHP")
    assert vrai("  s:\n    cs-uri-stem|startswith: /a\n  condition: s", "/admin")
    assert vrai("  s:\n    c-ip|cidr: 203.0.113.0/24\n  condition: s")
    assert not vrai("  s:\n    c-ip|cidr: 10.0.0.0/8\n  condition: s")
    assert vrai("  s:\n    sc-status|gte: 500\n  condition: s", code=503)
    assert not vrai("  s:\n    sc-status|lt: 500\n  condition: s", code=503)
    assert vrai("  s:\n    cs-referer: null\n  condition: s") is False  # le champ vaut « - »
    assert vrai("  s:\n    absent: null\n  condition: s")
    assert vrai(r"  s:\n    cs-uri|re: 'q=\d$'".replace(r"\n", "\n") + "\n  condition: s")
    assert vrai("  s:\n    - 'GET /a'\n    - rien\n  condition: s")  # mots-clés


def test_conditions():
    base = "  a:\n    cs-method: GET\n  b1:\n    sc-status: 404\n  b2:\n    sc-status: 200\n"
    for condition, attendu in {
        "a and b1": False,
        "a and not b1": True,
        "b1 or a and b2": True,
        "not (a and b2)": False,
        "1 of b*": True,
        "all of b*": False,
        "1 of them": True,
        "a and (b1 or b2)": True,
        "not a or not b1": True,
    }.items():
        assert vrai(base + f"  condition: {condition}") is attendu, condition


@pytest.mark.parametrize(
    ("detection", "message"),
    [
        ("  s:\n    cs-uri|base64: x\n  condition: s", "modificateur non géré"),
        ("  s:\n    cs-uri: x\n  condition: t", "sélection inconnue"),
        ("  s:\n    cs-uri: x\n  condition: s and", "incomplète"),
        ("  s:\n    cs-uri: x\n  condition: (s", "incomplète"),
        ("  s:\n    cs-uri: x\n  condition: s s", "mal formée"),
        ("  s:\n    cs-uri: x\n  condition: s | count() > 5", "correlation"),
        ("  s:\n    cs-uri|re: '('\n  condition: s", "expression régulière"),
        ("  s: {}\n  condition: s", "vide"),
        ("  s:\n    cs-uri: x", "condition"),
        ("  s:\n    cs-uri: x\n  timeframe: 5m\n  condition: s", "timeframe"),
    ],
)
def test_ce_qui_n_est_pas_gere_est_refuse(detection, message):
    with pytest.raises(RegleInvalide, match=message):
        regle(detection)


def correlation(**champs):
    base = {"type": "event_count", "rules": "[a]", "timespan": "5m", "condition": "{gte: 3}"}
    lignes = "".join(f"  {k}: {v}\n" for k, v in (base | champs).items() if v)
    return lire_regle(f"title: t\nname: c\nlevel: low\ncorrelation:\n{lignes}")


def test_correlations_refusees():
    assert correlation()[0].fenetre == 300
    assert correlation(condition="{gt: 3}")[0].seuil == 4
    for champs, message in [
        ({"type": "mystere"}, "type"),
        ({"timespan": "bientôt"}, "timespan"),
        ({"condition": "{lte: 3}"}, "gte"),
        ({"condition": None}, "seuil"),
        ({"type": "value_count"}, "field"),
        ({"type": "temporal"}, "seuil"),
        ({"type": "temporal", "condition": None}, "relier"),
    ]:
        with pytest.raises(RegleInvalide, match=message):
            correlation(**champs)


def test_dossiers_de_regles(tmp_path):
    entete = "title: t\nlevel: low\n"
    lien = "correlation:\n  type: event_count\n  rules: [{}]\n"
    lien += "  timespan: 5m\n  condition:\n    gte: 2\n"
    (tmp_path / "a.yml").write_text(entete + "name: a\n" + lien.format("b"))
    with pytest.raises(RegleInvalide, match="règle inconnue « b »"):
        charger([tmp_path])
    (tmp_path / "b.yml").write_text(entete + "name: b\n" + lien.format("a"))
    with pytest.raises(RegleInvalide, match="boucle"):
        charger([tmp_path])
    (tmp_path / "b.yml").write_text(entete + "name: a\n" + lien.format("a"))
    with pytest.raises(RegleInvalide, match="existe déjà"):
        charger([tmp_path])
    with pytest.raises(RegleInvalide, match="aucune règle"):
        charger([tmp_path / "absent"])
    for texte in ("- liste", "a: [", "title: !!python/object/apply:os.system ['true']"):
        with pytest.raises(RegleInvalide):
            lire_regle(texte)


def test_les_regles_fournies_suivent_le_format_officiel():
    """pySigma est la bibliothèque de référence du projet Sigma."""
    fichiers = sorted(REGLES_FOURNIES.rglob("*.yml"))
    collection = SigmaCollection.load_ruleset(fichiers)
    assert not collection.errors
    assert len(collection.rules) == len(fichiers) == len(charger())
    collection.resolve_rule_references()


def test_les_regles_fournies_sont_completes():
    regles = charger()
    assert {type(r) is Correlation for r in regles} == {True, False}
    for r in regles:
        assert r.description, r.nom
        assert set(r.masquee_par) <= {x.nom for x in regles}
        if r.niveau != "informational":
            assert r.conseil and r.faux_positifs and r.techniques, r.nom
            assert set(r.techniques) <= TECHNIQUES.keys(), r.nom


def test_un_attaquant_ne_peut_pas_ralentir_les_regles():
    """Certaines expressions régulières explosent sur un texte bien choisi (ReDoS)."""
    regles = [r for r in charger() if not isinstance(r, Correlation) and "web" in r.sources]
    motifs = [
        "' or ",
        "../",
        "<a ",
        "${",
        "(((",
        "/*",
        "%25",
        " ",
        "a",
        "'",
        "select from ",
        "() {",
    ]
    motifs += ["%%", "' ", "or 1", "<script", "=..", "&&", ";", "or a a ", "/uploads/"]
    for motif in motifs:
        texte = re.sub(r"[\" ]", lambda m: f"%{ord(m[0]):02x}", motif * (12_000 // len(motif)))
        debut = time.perf_counter()
        for e in requete(f"/{texte[:14_000]}", agent=motif.replace('"', "") * 500) or ():
            for r in regles:
                r.test(e)
        assert time.perf_counter() - debut < 1.5, motif
