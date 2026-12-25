"""Les techniques MITRE ATT&CK utilisées par les règles fournies (version 20.2).

© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of
The MITRE Corporation. Vérifié contre le fichier officiel par outils/verifier_attack.py.
"""

# Dans l'ordre d'une attaque. Clé officielle, nom français.
TACTIQUES = {
    "reconnaissance": "Reconnaissance",
    "initial-access": "Accès initial",
    "execution": "Exécution",
    "credential-access": "Vol d'identifiants",
    "privilege-escalation": "Élévation de privilèges",
    "persistence": "Persistance",
}

TECHNIQUES = {
    "T1595.002": ("Vulnerability Scanning", "reconnaissance"),
    "T1595.003": ("Wordlist Scanning", "reconnaissance"),
    "T1190": ("Exploit Public-Facing Application", "initial-access"),
    "T1189": ("Drive-by Compromise", "initial-access"),
    "T1078": ("Valid Accounts", "initial-access"),
    "T1078.003": ("Local Accounts", "initial-access"),
    "T1059.004": ("Unix Shell", "execution"),
    "T1110": ("Brute Force", "credential-access"),
    "T1110.001": ("Password Guessing", "credential-access"),
    "T1110.003": ("Password Spraying", "credential-access"),
    "T1552.001": ("Credentials In Files", "credential-access"),
    "T1548.003": ("Sudo and Sudo Caching", "privilege-escalation"),
    "T1098.007": ("Additional Local or Domain Groups", "privilege-escalation"),
    "T1136.001": ("Local Account", "persistence"),
    "T1505.003": ("Web Shell", "persistence"),
}


def lien(technique: str) -> str:
    return "https://attack.mitre.org/techniques/" + technique.replace(".", "/") + "/"
