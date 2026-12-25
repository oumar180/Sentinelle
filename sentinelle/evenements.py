"""Un événement : une ligne de journal, découpée en champs."""

from dataclasses import dataclass, field

# Comment chaque type d'événement se présente aux règles Sigma (leur bloc « logsource »).
SOURCES = {
    "sshd": {"product": "linux", "service": "sshd"},
    "sudo": {"product": "linux", "service": "sudo"},
    "auth": {"product": "linux", "service": "auth"},
    "web": {"category": "webserver"},
}

# Le nom du champ qui porte l'adresse du client dépend du journal.
CHAMPS_IP = ("src_ip", "c-ip")


@dataclass(slots=True)
class Evenement:
    temps: float  # secondes depuis 1970, UTC
    source: str  # une clé de SOURCES
    champs: dict[str, str]
    brut: str
    fichier: str = ""
    ligne: int = 0

    @property
    def ip(self) -> str | None:
        return next((self.champs[c] for c in CHAMPS_IP if self.champs.get(c)), None)


@dataclass(slots=True)
class Bilan:
    """Ce qui a été lu, et surtout ce qui ne l'a pas été : un rapport doit pouvoir l'avouer."""

    fichiers: dict[str, str] = field(default_factory=dict)  # nom -> format
    lignes: int = 0
    evenements: int = 0
    ignorees: int = 0  # comprises, mais sans intérêt ici (cron, PAM, etc.)
    incomprises: int = 0
    debut: float | None = None
    fin: float | None = None

    def noter(self, temps: float) -> None:
        self.debut = temps if self.debut is None else min(self.debut, temps)
        self.fin = temps if self.fin is None else max(self.fin, temps)
