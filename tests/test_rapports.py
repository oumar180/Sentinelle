import json
import os
import re
import subprocess
import sys
import time

import pytest

from sentinelle import cli
from sentinelle.evenements import Bilan
from sentinelle.incidents import regrouper
from sentinelle.lecteurs import lire_tout
from sentinelle.moteur import Moteur
from sentinelle.rapport import en_html, en_json
from sentinelle.sigma import charger
from sentinelle.simulateur import Simulateur
from sentinelle.texte import afficher, propre, resume

from .outils import ATTAQUANT, alertes, echec, requete, succes, syslog


@pytest.mark.parametrize("graine", range(10))
def test_journee_simulee(graine, tmp_path):
    """Toutes les attaques prévues, et rien d'autre, malgré les pièges du trafic normal."""
    journee = Simulateur(graine).journee()
    evenements = lire_tout(journee.ecrire(tmp_path), Bilan())
    trouve = {(a.cle, a.regle.nom) for a in Moteur(charger()).analyser(evenements)}
    assert trouve == journee.attendu


def bilan_de(trouvees):
    b = Bilan(fichiers={"auth.log": "journal système"}, lignes=10)
    for a in trouvees:
        b.noter(a.debut)
        b.noter(a.fin)
    return b


def intrusion():
    return alertes(
        [e for k in range(12) for e in echec(k * 5)],
        succes(70),
        syslog("new user: name=eve, UID=1002, GID=1002", 300, "useradd"),
        syslog("add 'eve' to group 'sudo'", 310, "usermod"),
    )


def test_un_incident_raconte_toute_l_histoire():
    (incident,) = regrouper(intrusion())
    assert incident.cle == ATTAQUANT
    assert incident.niveau == "critical"
    regles = [a.regle.nom for a in incident.alertes]
    assert "ajout_groupe_administrateur" in regles  # rattaché, bien que sans adresse
    assert "ssh_insistance" not in regles  # déjà dit par ssh_force_brute
    assert incident.tactiques[0] == "Accès initial"


def test_un_compte_cree_ailleurs_reste_a_part():
    autre = alertes(syslog("new user: name=zoe, UID=1003, GID=1003", 9000, "useradd"))
    incidents = regrouper([*intrusion(), *autre])
    assert [i.niveau for i in incidents] == ["critical", "low"]


def test_niveau_minimal_et_ordre():
    trouvees = [*alertes(requete("/.env", code=404, ip="192.0.2.8")), *intrusion()]
    assert [i.niveau for i in regrouper(trouvees)] == ["critical", "low"]
    assert [i.niveau for i in regrouper(trouvees, "medium")] == ["critical"]


def test_resume():
    assert resume([]) == "Aucune attaque reconnue."
    assert resume(regrouper(intrusion())) == "1\u00a0intrusion probable."


PIEGE = "<script>alert(1)</script>"


def test_le_html_n_execute_rien():
    trouvees = alertes(
        requete(f"/{PIEGE.replace(' ', '')}", agent="sqlmap<img src=x onerror=alert(1)>"),
        [e for k in range(12) for e in echec(k, user=f"{PIEGE}{k}")],
    )
    page = en_html(regrouper(trouvees), bilan_de(trouvees))
    assert "<script" not in page
    assert "<img" not in page
    assert "&lt;script&gt;" in page
    assert "default-src 'none'" in page
    # Aucune ressource extérieure : seulement des liens vers MITRE, à cliquer.
    assert set(re.findall(r'(?:src|href)="(https?://[^/"]+)', page)) == {"https://attack.mitre.org"}


def test_le_terminal_n_obeit_pas_au_journal():
    pirate = "\x1b[2J\x1b]0;titre\x07 \u202egnp.exe \x9b31m"
    assert "\x1b" not in propre(pirate) and "\u202e" not in propre(pirate)
    assert "\x9b" not in propre(pirate)
    trouvees = alertes([e for k in range(12) for e in echec(k, user=f"a\x1b[2J{k}")])
    texte = afficher(regrouper(trouvees), bilan_de(trouvees))
    assert "\x1b" not in texte and "\\x1b" in texte


def test_json():
    trouvees = intrusion()
    donnees = json.loads(en_json(regrouper(trouvees), bilan_de(trouvees)))
    assert donnees["incidents"][0]["source"] == ATTAQUANT
    assert donnees["incidents"][0]["alertes"][0]["preuves"]


def test_rapport_vide():
    page = en_html([], Bilan())
    assert "Cela ne prouve pas" in page


# --- Commandes


@pytest.fixture
def journaux(tmp_path):
    return Simulateur().journee().ecrire(tmp_path)


def test_analyser(journaux, tmp_path, capsys):
    html, fichier = tmp_path / "r.html", tmp_path / "r.json"
    html.touch(mode=0o644)
    options = ["--html", str(html), "--json", str(fichier), "--fuseau", "Europe/Paris"]
    assert cli.main(["analyser", *journaux, *options]) == 0
    assert "3\u00a0intrusions probables" in capsys.readouterr().out
    assert "21/12/2026 à 01:00" in html.read_text()  # minuit UTC, affiché à Paris
    assert len(json.loads(fichier.read_text())["incidents"]) == 7
    assert html.stat().st_mode & 0o077 == 0, "le rapport doit rester privé"


def test_code_de_sortie(journaux):
    assert cli.main(["analyser", *journaux, "--echec-si", "critical"]) == 1
    assert cli.main(["analyser", journaux[1], "--echec-si", "critical", "--niveau", "low"]) == 1


def test_erreurs_claires(tmp_path, capsys):
    assert cli.main(["analyser", str(tmp_path / "absent.log")]) == 2
    assert "absent.log" in capsys.readouterr().err
    (tmp_path / "r.yml").write_text("title: x")
    assert cli.main(["regles", "--regles", str(tmp_path)]) == 2
    assert "r.yml" in capsys.readouterr().err
    with pytest.raises(SystemExit):
        cli.main(["demo", "--fuseau", "Mars/Olympus"])


def test_demo_et_regles(tmp_path, capsys):
    assert cli.main(["demo", "--dossier", str(tmp_path / "d")]) == 0
    assert (tmp_path / "d" / "rapport.html").exists()
    assert cli.main(["regles"]) == 0
    assert "règles valides" in capsys.readouterr().out


def test_entree_standard(journaux):
    with open(journaux[0], "rb") as journal:
        sortie = subprocess.run(
            [sys.executable, "-m", "sentinelle", "analyser", "-", "--json", "-"],
            stdin=journal,
            capture_output=True,
            check=True,
        )
    assert json.loads(sortie.stdout)["incidents"]


def test_surveiller_en_direct_malgre_une_rotation(tmp_path):
    journal = tmp_path / "auth.log"
    vieux = (
        "2026-03-02T08:00:{:02d}+00:00 srv sshd[1]: Failed password for root from {} port 9 ssh2\n"
    )
    journal.write_text("".join(vieux.format(s, "192.0.2.200") for s in range(20)))
    sortie = tmp_path / "sortie.txt"
    with sortie.open("w") as f:
        commande = [sys.executable, "-m", "sentinelle", "surveiller", str(journal)]
        processus = subprocess.Popen(commande, stdout=f)
    try:

        def attendre(texte):
            limite = time.time() + 15
            while texte not in sortie.read_text():
                assert time.time() < limite, sortie.read_text()
                time.sleep(0.05)

        attendre("Je surveille")
        time.sleep(0.5)
        with journal.open("a") as f:
            f.write("".join(vieux.format(s, "192.0.2.1") for s in range(20, 32)))
        attendre("192.0.2.1 : Mots de passe SSH")
        os.rename(journal, tmp_path / "auth.log.1")
        journal.write_text("".join(vieux.format(s, "192.0.2.2") for s in range(33, 45)))
        attendre("192.0.2.2 : Mots de passe SSH")
        assert "192.0.2.200" not in sortie.read_text(), "ce qui est ancien n'est pas relu"
    finally:
        processus.kill()
        processus.wait()
