"""Compare sentinelle/attack.py au fichier officiel de MITRE.

    python outils/verifier_attack.py enterprise-attack.json

Le fichier (55 Mo) vient de https://github.com/mitre-attack/attack-stix-data
"""

import json
import sys
from pathlib import Path

from sentinelle.attack import TECHNIQUES
from sentinelle.sigma import charger

objets = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))["objects"]
version = next(o["x_mitre_version"] for o in objets if o["type"] == "x-mitre-collection")
officiel = {
    o["external_references"][0]["external_id"]: (
        o["name"],
        [k["phase_name"] for k in o["kill_chain_phases"]],
    )
    for o in objets
    if o["type"] == "attack-pattern" and not o.get("revoked") and not o.get("x_mitre_deprecated")
}
erreurs = []
for technique, (nom, tactique) in TECHNIQUES.items():
    vrai_nom, tactiques = officiel.get(technique, (None, []))
    if nom != vrai_nom or tactique not in tactiques:
        erreurs.append(f"{technique} : {nom} / {tactique}, officiel : {vrai_nom} / {tactiques}")
utilisees = {t for regle in charger() for t in regle.techniques}
erreurs += [f"{t} : absente de attack.py" for t in sorted(utilisees - TECHNIQUES.keys())]
erreurs += [f"{t} : jamais utilisée" for t in sorted(TECHNIQUES.keys() - utilisees)]
print("\n".join(erreurs) or f"{len(TECHNIQUES)} techniques conformes à ATT&CK {version}")
sys.exit(bool(erreurs))
