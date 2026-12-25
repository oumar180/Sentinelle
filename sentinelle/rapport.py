"""Rapports à garder ou à transmettre : JSON pour une machine, HTML pour une personne.

La page HTML tient dans un seul fichier, sans script ni appel extérieur. Une politique de contenu
l'interdit même au navigateur, car la page montre des lignes écrites par un attaquant.
"""

import json
from datetime import UTC, datetime, tzinfo
from html import escape

from . import __version__
from .attack import TACTIQUES, TECHNIQUES, lien
from .evenements import Bilan
from .incidents import LIBELLES, Incident
from .texte import heure, pluriel, propre, quelques, resume

INCIDENTS_FRISE = 12
CONSEILS = 3


def en_json(incidents: list[Incident], bilan: Bilan) -> str:
    def iso(t: float | None) -> str | None:
        return None if t is None else datetime.fromtimestamp(t, UTC).isoformat()

    return json.dumps(
        {
            "sentinelle": __version__,
            "journaux": bilan.fichiers,
            "lignes": bilan.lignes,
            "lignes_incomprises": bilan.incomprises,
            "debut": iso(bilan.debut),
            "fin": iso(bilan.fin),
            "incidents": [
                {
                    "source": i.cle,
                    "niveau": i.niveau,
                    "verdict": i.verdict,
                    "debut": iso(i.debut),
                    "fin": iso(i.fin),
                    "techniques": i.techniques,
                    "alertes": [
                        {
                            "regle": a.regle.nom,
                            "titre": a.regle.titre,
                            "niveau": a.regle.niveau,
                            "techniques": a.regle.techniques,
                            "debut": iso(a.debut),
                            "fin": iso(a.fin),
                            "evenements": a.nombre,
                            "comptes": list(a.comptes),
                            "adresses": list(a.adresses),
                            "preuves": [
                                {"fichier": p.fichier, "ligne": p.ligne, "texte": p.brut}
                                for p in a.preuves
                            ],
                        }
                        for a in i.alertes
                    ],
                }
                for i in incidents
            ],
        },
        ensure_ascii=False,
        indent=2,
    )


STYLE = """
:root{--nuit:#16223f;--nuit-2:#223157;--encre:#1c2436;--gris:#5a6479;--trait:#dde1ea;--fond:#f5f6f9;
--critical:#b3142b;--high:#b8480b;--medium:#7d5a00;--low:#2f5f8a;--informational:#5a6479}
*{box-sizing:border-box}
body{margin:0;background:#fff;color:var(--encre);font:16px/1.55 system-ui,"Segoe UI",Roboto,sans-serif}
.large{max-width:1080px;margin:0 auto;padding:0 24px}
header{background:var(--nuit);color:#fff;padding:40px 0 32px}
header p{margin:0;color:#c3cce2}
h1{font-size:clamp(1.6rem,4vw,2.5rem);line-height:1.15;margin:8px 0 12px;max-width:30ch;
text-wrap:balance;letter-spacing:-.015em}
h2{font-size:1.4rem;margin:56px 0 8px;letter-spacing:-.01em}
h3{font-size:1.25rem;margin:0;overflow-wrap:anywhere}
a{color:#2348a8}
a:focus-visible,.defile:focus-visible,summary:focus-visible{outline:3px solid #f2b134;outline-offset:2px}
.defile{margin-top:32px;overflow-x:auto}
.frise{width:100%;min-width:760px;height:auto;display:block}
.frise text{font:13px system-ui,"Segoe UI",Roboto,sans-serif;fill:#dfe5f3}
.frise .axe{fill:#a9b5d1}
.frise line{stroke:#3a4a75}
.f-critical{fill:#ff6b76}.f-high{fill:#ff9f55}.f-medium{fill:#f5d06a}.f-low{fill:#8fbce6}
.f-informational{fill:#a9b5d1}
.legende{display:flex;flex-wrap:wrap;gap:4px 20px;margin-top:12px;font-size:.875rem;color:#dfe5f3}
.legende i{display:inline-block;width:18px;height:8px;border-radius:4px;margin-right:8px}
.l-critical{background:#ff6b76}.l-high{background:#ff9f55}.l-medium{background:#f5d06a}
.l-low{background:#8fbce6}.l-informational{background:#a9b5d1}
.incident{border-top:2px solid var(--encre);padding:24px 0 8px;margin-top:32px;break-inside:avoid-page}
.tete{display:flex;flex-wrap:wrap;gap:8px 16px;align-items:center}
.niveau{color:#fff;font-weight:650;font-size:.875rem;padding:3px 10px;border-radius:4px}
.n-critical{background:var(--critical)}.n-high{background:var(--high)}.n-medium{background:var(--medium)}
.n-low{background:var(--low)}.n-informational{background:var(--informational)}
.quand{color:var(--gris);margin:6px 0 0}
ol.fil{list-style:none;margin:20px 0;padding:0}
ol.fil>li{display:grid;grid-template-columns:128px 1fr;gap:0 20px;padding:12px 0;border-top:1px solid var(--trait)}
ol.fil time{color:var(--gris);font-variant-numeric:tabular-nums}
ol.fil strong{display:block}
ol.fil p{margin:2px 0 0;color:var(--gris)}
.point{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:8px}
details{margin-top:8px}
summary{cursor:pointer;color:#2348a8;width:fit-content}
pre{background:var(--fond);padding:12px 14px;margin:8px 0 0;font:13px/1.6 ui-monospace,Menlo,Consolas,monospace;
white-space:pre-wrap;overflow-wrap:anywhere;border-radius:4px}
.faire{background:var(--fond);padding:16px 20px;border-radius:6px}
.faire strong{display:block;margin-bottom:4px}
.faire ul{margin:0;padding-left:20px}
.table{overflow-x:auto}
table{border-collapse:collapse;width:100%;margin-top:16px}
th,td{text-align:left;padding:10px 16px 10px 0;border-bottom:1px solid var(--trait);vertical-align:top}
th{color:var(--gris);font-weight:600}
footer{color:var(--gris);border-top:1px solid var(--trait);margin-top:64px;padding:24px 0 48px;font-size:.9rem}
@media(max-width:600px){ol.fil>li{grid-template-columns:1fr}.large{padding:0 16px}}
@media print{header{background:#fff;color:#000;padding-top:0}header p,.legende{color:#333}
.frise{background:var(--nuit)}*{print-color-adjust:exact}}
"""


def _graduations(debut: float, fin: float, fuseau: tzinfo | None) -> list[float]:
    """De 3 à 7 heures rondes dans la période."""
    minutes = (1, 2, 5, 10, 15, 30, 60, 120, 180, 240, 360, 720, 1440, 2880, 7200, 14400, 43200)
    pas = next((m * 60 for m in minutes if (fin - debut) / (m * 60) <= 6), fin - debut)
    decalage = datetime.fromtimestamp(debut, fuseau).astimezone(fuseau).utcoffset().total_seconds()
    premier = -(-(debut + decalage) // pas) * pas - decalage
    return [premier + k * pas for k in range(8) if premier + k * pas <= fin]


def _frise(incidents: list[Incident], bilan: Bilan, fuseau: tzinfo | None) -> str:
    """Qui attaque, et quand : une ligne par source, une marque par alerte."""
    montres = incidents[:INCIDENTS_FRISE]
    if not montres:
        return ""
    debut, fin = bilan.debut, max(bilan.fin, bilan.debut + 60)
    gauche, large, pas = 210, 1032, 30
    utile = large - gauche - 10
    haut = len(montres) * pas

    def x(t: float) -> float:
        return gauche + (t - debut) / (fin - debut) * utile

    corps = []
    for t in _graduations(debut, fin, fuseau):
        ancre = "start" if x(t) < gauche + 30 else "end" if x(t) > large - 40 else "middle"
        texte = heure(t, fuseau, "%d/%m %H:%M" if fin - debut > 86_400 * 1.5 else "%H:%M")
        corps.append(f'<line x1="{x(t):.1f}" x2="{x(t):.1f}" y1="0" y2="{haut}"/>')
        corps.append(
            f'<text class="axe" x="{x(t):.1f}" y="{haut + 20}" text-anchor="{ancre}">{texte}</text>'
        )
    for rang, incident in enumerate(montres):
        y = rang * pas + pas / 2
        corps.append(f'<text x="0" y="{y + 5}">{escape(propre(incident.cle, 28))}</text>')
        corps.append(f'<line x1="{gauche}" x2="{large - 10}" y1="{y}" y2="{y}"/>')
        for a in sorted(incident.alertes, key=lambda a: a.regle.niveau == incident.niveau):
            largeur = max(x(a.fin) - x(a.debut), 8)
            depart = min(x(a.debut), large - 10 - largeur)
            corps.append(
                f'<rect class="f-{a.regle.niveau}" x="{depart:.1f}" y="{y - 6}" '
                f'width="{largeur:.1f}" height="12" rx="4"><title>{escape(a.regle.titre)}, '
                f"{heure(a.debut, fuseau, '%d/%m %H:%M')}</title></rect>"
            )
    niveaux = [n for n in LIBELLES if any(a.regle.niveau == n for i in montres for a in i.alertes)]
    legende = "".join(f'<span><i class="l-{n}"></i>{LIBELLES[n]}</span>' for n in niveaux)
    reste = len(incidents) - len(montres)
    suite = (
        f"<span>et {pluriel(reste, 'autre source', 'autres sources')} plus bas</span>"
        if reste
        else ""
    )
    return (
        f'<div class="defile" tabindex="0"><svg class="frise" viewBox="0 0 {large} {haut + 28}" role="img" '
        f'aria-label="Moments des attaques, source par source">{"".join(corps)}</svg></div>'
        f'<div class="legende">{legende}{suite}</div>'
    )


def _techniques(techniques) -> str:
    return ", ".join(
        f'<a href="{lien(t)}" rel="noreferrer">{t}'
        f"{' ' + escape(TECHNIQUES[t][0]) if t in TECHNIQUES else ''}</a>"
        for t in techniques
    )


def _incident(incident: Incident, fuseau: tzinfo | None) -> str:
    fil = []
    for a in incident.alertes:
        details = [pluriel(a.nombre, "événement")]
        if a.fin - a.debut >= 60:
            details.append(f"jusqu'à {heure(a.fin, fuseau, '%H:%M:%S')}")
        if a.comptes:
            mot = "comptes" if len(a.comptes) > 1 else "compte"
            details.append(f"{mot} : {escape(quelques(list(a.comptes)))}")
        if len(a.adresses) > 1:
            details.append(f"{len(a.adresses)} adresses : {escape(quelques(list(a.adresses), 3))}")
        preuves = "\n".join(
            escape(f"{propre(p.fichier, 60)}:{p.ligne}  {propre(p.brut, 600)}") for p in a.preuves
        )
        doute = f"<p>Peut aussi être : {escape(' ; '.join(a.regle.faux_positifs))}.</p>"
        fil.append(
            f"<li><time>{heure(a.debut, fuseau, '%d/%m %H:%M:%S')}</time><div>"
            f'<strong><span class="point n-{a.regle.niveau}"></span>{escape(a.regle.titre)}</strong>'
            f"<p>{', '.join(details)}. {_techniques(a.regle.techniques)}</p>"
            f"<details><summary>Voir les lignes du journal</summary><pre>{preuves}</pre>"
            f"{doute if a.regle.faux_positifs else ''}</details></div></li>"
        )
    conseils = "".join(f"<li>{escape(c)}</li>" for c in incident.conseils[:CONSEILS])
    faire = (
        f'<div class="faire"><strong>À faire</strong><ul>{conseils}</ul></div>' if conseils else ""
    )
    return (
        f'<section class="incident"><div class="tete">'
        f'<span class="niveau n-{incident.niveau}">{LIBELLES[incident.niveau]}</span>'
        f"<h3>{escape(propre(incident.cle, 80))} : {incident.verdict.lower()}</h3></div>"
        f'<p class="quand">Du {heure(incident.debut, fuseau, "%d/%m/%Y à %H:%M")} '
        f"au {heure(incident.fin, fuseau, '%d/%m/%Y à %H:%M')}</p>"
        f'<ol class="fil">{"".join(fil)}</ol>{faire}</section>'
    )


def _tableau(incidents: list[Incident]) -> str:
    vues: dict[str, set[str]] = {}
    for i in incidents:
        for t in i.techniques:
            vues.setdefault(t, set()).add(i.cle)
    ordre = list(TACTIQUES)
    lignes = "".join(
        f"<tr><td>{TACTIQUES[TECHNIQUES[t][1]]}</td><td>{_techniques([t])}</td><td>{len(vues[t])}</td></tr>"
        for t in sorted(
            (t for t in vues if t in TECHNIQUES), key=lambda t: ordre.index(TECHNIQUES[t][1])
        )
    )
    return (
        "<h2>Ce que cherchaient les attaquants</h2>"
        '<div class="table"><table><thead><tr><th>Étape</th><th>Technique MITRE ATT&amp;CK</th>'
        f"<th>Sources</th></tr></thead><tbody>{lignes}</tbody></table></div>"
        if lignes
        else ""
    )


def en_html(incidents: list[Incident], bilan: Bilan, fuseau: tzinfo | None = None) -> str:
    phrase = resume(incidents)
    if bilan.debut is None:
        periode = "Aucun événement à analyser"
    else:
        periode = (
            f"Du {heure(bilan.debut, fuseau, '%d/%m/%Y à %H:%M')} "
            f"au {heure(bilan.fin, fuseau, '%d/%m/%Y à %H:%M')}"
        )
    journaux = ", ".join(escape(propre(nom, 80)) for nom in bilan.fichiers)
    alerte_lecture = (
        f" {pluriel(bilan.incomprises, 'ligne')} hors format n'ont pas pu être analysées."
        if bilan.incomprises
        else ""
    )
    fuseau_nom = datetime.now(fuseau).astimezone(fuseau).tzname() or "heure locale"
    return f"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Rapport Sentinelle</title>
<style>{STYLE}</style>
</head>
<body>
<header><div class="large">
<p>{periode}</p>
<h1>{phrase}</h1>
<p>{pluriel(bilan.lignes, "ligne lue", "lignes lues")} dans {journaux or "aucun journal"}.{alerte_lecture}</p>
{_frise(incidents, bilan, fuseau)}
</div></header>
<main class="large">
{"".join(_incident(i, fuseau) for i in incidents) or "<h2>Rien à signaler</h2><p>Aucune règle n'a reconnu d'attaque. Cela ne prouve pas qu'il n'y en a pas eu.</p>"}
{_tableau(incidents)}
</main>
<footer><div class="large">
Rapport produit par Sentinelle {__version__}. Heures affichées en {escape(fuseau_nom)}. Ce rapport repose sur
des journaux qu'un intrus devenu administrateur a pu modifier. Il contient des adresses IP, qui sont des
données personnelles : ne le publiez pas. Techniques : © The MITRE Corporation, reproduites avec sa permission.
</div></footer>
</body>
</html>
"""
