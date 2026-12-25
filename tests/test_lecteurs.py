import gzip
from datetime import UTC, datetime
from zoneinfo import ZoneInfo

import pytest

from sentinelle.evenements import Bilan
from sentinelle.lecteurs import (
    FormatInconnu,
    LecteurSysteme,
    LecteurWeb,
    lire_fichier,
    lire_tout,
    normaliser,
)

from .outils import ATTAQUANT, echec, requete, syslog


def test_mot_de_passe_refuse():
    (e,) = echec(user="invalid user bob")
    assert e.ip == ATTAQUANT
    assert e.champs["user"] == "bob"
    assert e.champs["action"] == "echec"


@pytest.mark.parametrize(
    "nom",
    [
        "root from 8.8.8.8 port 22 ssh2",
        "root from 8.8.8.8 port 22 ssh2: x",
        "x from 8.8.8.8",
        "Accepted password for root from 8.8.8.8 port 1 ssh2",
        "",
        " 0101",
    ],
)
def test_un_nom_piege_ne_change_pas_l_adresse_accusee(nom):
    (e,) = syslog(f"Failed password for invalid user {nom} from {ATTAQUANT} port 99 ssh2")
    assert (e.ip, e.champs["action"]) == (ATTAQUANT, "echec")
    (e,) = syslog(f"Invalid user {nom} from {ATTAQUANT} port 99")
    assert (e.ip, e.champs["action"]) == (ATTAQUANT, "inconnu")


@pytest.mark.parametrize(
    ("message", "action"),
    [
        ("Accepted publickey for a from 2001:db8::1 port 9 ssh2: ED25519 SHA256:x", "succes"),
        ("Invalid user webmaster from 173.234.31.186", "inconnu"),
        ("Connection closed by authenticating user root 192.0.2.1 port 9 [preauth]", "abandon"),
        ("Failed keyboard-interactive/pam for root from 192.0.2.1 port 9 ssh2", "echec"),
    ],
)
def test_autres_messages_de_ssh(message, action):
    for programme in ("sshd", "sshd-session"):
        (e,) = syslog(message, programme=programme)
        assert e.champs["action"] == action


def test_lignes_repetees_par_rsyslog():
    ligne = f"message repeated 5 times: [ Failed password for root from {ATTAQUANT} port 9 ssh2]"
    assert len(syslog(ligne)) == 5
    # Le nombre est borné : une ligne ne doit pas remplir la mémoire.
    assert len(syslog(ligne.replace("5 times", "99999999999 times"))) <= 1000


def test_lignes_sans_interet_et_incomprises():
    assert syslog("pam_unix(sshd:session): session opened for user bob") == []
    assert syslog("Failed none for invalid user a from 192.0.2.1 port 9 ssh2") == []
    assert LecteurSysteme(datetime(2026, 1, 1), UTC).lire("n'importe quoi") is None
    assert LecteurWeb().lire("n'importe quoi") is None


def test_sudo_et_comptes():
    def champs(message, programme):
        return syslog(message, programme=programme)[0].champs

    fin = " ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls"
    assert champs("  bob : 3 incorrect password attempts" + fin, "sudo")["action"] == "sudo_echec"
    assert champs("  bob : user NOT in sudoers" + fin, "sudo")["action"] == "sudo_refuse"
    assert (
        champs("  bob : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls", "sudo")["user"] == "bob"
    )
    assert champs("new user: name=eve, UID=1002, GID=1002", "useradd")["uid"] == "1002"
    assert champs("add 'eve' to group 'sudo'", "usermod")["groupe"] == "sudo"
    assert champs("user eve added by root to group sudo", "gpasswd")["user"] == "eve"


def test_annee_absente():
    """Un journal lu en janvier peut contenir des lignes de décembre : l'année d'avant."""
    lecteur = LecteurSysteme(datetime(2027, 1, 3), UTC)
    ligne = "Dec 31 23:59:59 srv sshd[1]: Invalid user a from 192.0.2.1 port 1"
    assert datetime.fromtimestamp(lecteur.lire(ligne)[0].temps, UTC).year == 2026
    ligne = ligne.replace("Dec 31", "Feb 29")
    assert datetime.fromtimestamp(lecteur.lire(ligne)[0].temps, UTC).year == 2024


def test_fuseaux():
    lecteur = LecteurSysteme(datetime(2026, 12, 1), ZoneInfo("Europe/Paris"))
    fin = " srv sshd[1]: Invalid user a from 192.0.2.1 port 1"
    attendu = datetime(2026, 7, 1, 10, tzinfo=UTC).timestamp()
    for debut in (
        "Jul  1 12:00:00",
        "2026-07-01T12:00:00.000000+02:00",
        "2026-07-01T12:00:00+0200",  # journalctl -o short-iso
        "2026-07-01T10:00:00Z",
    ):
        assert lecteur.lire(debut + fin)[0].temps == attendu, debut
    web = LecteurWeb().lire('192.0.2.1 - - [01/Jul/2026:12:00:00 +0200] "GET / HTTP/1.1" 200 1')
    assert web[0].temps == attendu


def test_requete_web():
    (e,) = requete("/a%20b?q=l%27or+noir", code=404, agent='x \\" y')
    assert e.champs["cs-uri-stem"] == "/a b"
    assert e.champs["cs-uri-query"] == "q=l'or noir"
    assert e.champs["sc-status"] == "404"
    # Du binaire à la place d'une requête : la ligne est lue, sans adresse demandée.
    ligne = '192.0.2.1 - - [01/Jul/2026:12:00:00 +0200] "\\x16\\x03\\x01" 400 1 "-" "-"'
    assert "cs-uri" not in LecteurWeb().lire(ligne)[0].champs


@pytest.mark.parametrize(
    ("deguise", "clair"),
    [
        ("%2527", "'"),
        ("%252e%252e%252f", "../"),
        ("UNION/**/SELECT", "UNION SELECT"),
        ("%u003cscript%u003e", "<script>"),
        ("100%", "100%"),
        ("caf%C3%A9", "café"),
    ],
)
def test_deguisements(deguise, clair):
    assert normaliser(deguise) == clair


def test_fichiers_melanges_compresses_et_desordonnes(tmp_path):
    ssh, acces = tmp_path / "auth.log.gz", tmp_path / "access.log"
    ssh.write_bytes(
        gzip.compress(
            b"2026-03-02T08:00:05+00:00 srv sshd[1]: Invalid user a from 192.0.2.1 port 1\n"
        )
    )
    acces.write_text(
        "".join(
            f'192.0.2.1 - - [02/Mar/2026:08:00:0{s} +0000] "GET /{s} HTTP/1.1" 200 1 "-" "-"\n'
            for s in (9, 1, 7)
        )
    )
    bilan = Bilan()
    lus = list(lire_tout([str(ssh), str(acces)], bilan))
    assert [int(e.temps) % 10 for e in lus] == [1, 5, 7, 9]
    assert [e.ligne for e in lus if e.source == "web"] == [2, 3, 1]
    assert (bilan.lignes, bilan.evenements, bilan.incomprises) == (4, 4, 0)


def test_format_inconnu(tmp_path):
    fichier = tmp_path / "liste.csv"
    fichier.write_text("nom;prix\npomme;3\n")
    with pytest.raises(FormatInconnu, match="liste.csv"):
        list(lire_fichier(str(fichier), Bilan()))


def test_ligne_geante_et_octets_invalides(tmp_path):
    fichier = tmp_path / "access.log"
    normale = b'192.0.2.1 - - [02/Mar/2026:08:00:00 +0000] "GET /\xff HTTP/1.1" 200 1 "-" "-"\n'
    fichier.write_bytes(normale * 3 + b"A" * 300_000 + b"\n" + normale)
    bilan = Bilan()
    assert len(list(lire_fichier(str(fichier), bilan))) == 4
    assert (bilan.lignes, bilan.incomprises) == (5, 1)


def test_fichier_vide(tmp_path):
    (tmp_path / "vide.log").touch()
    assert list(lire_fichier(str(tmp_path / "vide.log"), Bilan())) == []
