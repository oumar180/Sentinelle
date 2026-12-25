# Sentinelle

[![CI](https://github.com/oumar180/Sentinelle/actions/workflows/ci.yml/badge.svg)](https://github.com/oumar180/Sentinelle/actions/workflows/ci.yml)

Sentinelle reads the SSH and web logs of a Linux server, recognises attacks and tells the story of each intrusion in order: how the attacker got in, what they opened, what they left behind.

![Report for a simulated day: three intrusions, two serious attacks](docs/rapport.png)

The commands, the reports and the code are in French.

## Try it

You need Python 3.11 or later.

```bash
git clone https://github.com/oumar180/Sentinelle.git
cd Sentinelle
python3 -m venv .venv && . .venv/bin/activate
pip install -e .
sentinelle demo
```

`demo` builds one day in the life of an imaginary server, with seven attacks hidden in normal traffic, then analyses it. The report is in `demo/rapport.html`.

### On real logs

```bash
sudo .venv/bin/sentinelle analyser /var/log/auth.log /var/log/nginx/access.log --html rapport.html
sudo journalctl -u ssh -o short-iso | sentinelle analyser -
sudo .venv/bin/sentinelle surveiller /var/log/auth.log
```

| Command | What it does |
|---|---|
| `analyser` | reads one or more logs, `.gz` included, and reports in the terminal, in HTML or in JSON |
| `surveiller` | follows logs live and announces each attack, even after a log rotation |
| `demo` | builds a day of attacks and analyses it |
| `regles` | checks and lists the rules |

`--echec-si high` exits with code 1 when a serious attack is found, which is handy in a scheduled job.

## What Sentinelle recognises

25 alerting rules mapped to 15 [MITRE ATT&CK](https://attack.mitre.org) techniques, plus 7 building blocks.

| Attack stage | Examples |
|---|---|
| Reconnaissance | hidden pages searched in bulk, requests for `.env` or `.git`, tools such as sqlmap or Nikto |
| Credential access | password guessing, many accounts tried, slow attacks, attacks spread over many addresses |
| Initial access | SQL injection, XSS, path traversal, Log4Shell, **a successful login right after an attack** |
| Privilege escalation | sudo refused, account added to the administrators |
| Persistence | account created after an intrusion, script executed from an upload folder |

One refused password is not an attack. Ten in five minutes, then a successful login, then a new administrator account: that is what Sentinelle connects.

## How good it is, measured

On data I did not write, with `python outils/mesurer.py`:

| Data | Result |
|---|---|
| Real SSH server exposed to the Internet ([loghub](https://github.com/logpai/loghub), 2,000 lines) | 498 of the 528 refused passwords come from a flagged address (94%) |
| 61,462 real web requests ([Elastic](https://github.com/elastic/examples)) | no alert |
| SQL injection, 3 lists never looked at while writing the rules ([SecLists](https://github.com/danielmiessler/SecLists)) | 193 of 215 recognised (90%) |
| Path traversal, 1 list never looked at | 544 of 569 (96%) |
| XSS, 2 lists never looked at | 6,109 of 6,120 (99.8%), mostly thanks to one very repetitive list; 62 of 73 (85%) on the other |

The lists I did look at to tune the rules score between 62% and 95%. They contain many fragments, such as the single word `update`: flagging it would raise alerts on normal visits.

Speed: one million web log lines in 43 seconds with 33 MB of memory, on a single core.

## How it works

```mermaid
flowchart LR
    J[auth.log<br>access.log] --> L[Readers<br>a line becomes an event]
    L --> R[Simple rules<br>is it suspicious?]
    R --> C[Correlations<br>how many, how fast,<br>in what order?]
    C --> I[Incidents<br>who, what, what to do?]
    I --> S[Terminal, HTML, JSON]
```

The rules use [Sigma](https://sigmahq.io), the format shared by detection teams. The tests check each of them with pySigma, the official library. To add your own: `--regles my-folder/`.

This one, shortened, reads "successful login right after a password attack":

```yaml
title: Connexion réussie juste après une attaque par mots de passe
correlation:
  type: temporal_ordered
  rules:
    - ssh_force_brute
    - ssh_succes_mot_de_passe
  group-by:
    - src_ip
  timespan: 10m
level: critical
```

The technical choices and the available fields are explained in [docs/FONCTIONNEMENT.md](docs/FONCTIONNEMENT.md) (in French).

## Sentinelle reads what an attacker wrote

A user name or a web address is chosen by the attacker, so the tool protects itself:

- a fake name such as `root from 8.8.8.8 port 22` does not get someone else accused;
- codes that clear or recolour a terminal are displayed, never executed;
- the HTML report contains no script and forbids any external request;
- memory use does not grow with the number of attempts made by an attacker;
- the report can only be read by the person who created it.

## Limits

- An attacker who became administrator can erase the logs. They must be copied to another machine.
- Form contents (POST) are not in a web log: an injection sent that way is invisible.
- An attempt is not a success. A log does not say whether an SQL injection worked.
- Website logins are recognised by their response codes (401, then 302). An application that answers 200 to a wrong password needs two rules adapted.
- Behind a proxy, the web server must log the visitor's real address.
- Sentinelle warns but blocks nothing. To block: fail2ban or CrowdSec.
- Only part of the Sigma format is supported. An unsupported rule is refused with an explanation, never ignored.

## Develop

```bash
pip install -e ".[dev]"
pytest
ruff check . && ruff format --check .
```
