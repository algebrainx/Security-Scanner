# Security-Scanner

**Ein Befehl, der Secrets, unsicheren Code und Fehlkonfigurationen in jedem Repository findet.**
Keine Abhängigkeiten, eine Python-Datei, läuft offline. Gebaut für die Fehler, die in schnell (und KI-gestützt)
gebauten Projekten ständig durchrutschen: committete `.env`-Dateien, hart codierte Keys, `verify=False`, `shell=True`,
offenes CORS, Root-Container, riskante GitHub Actions und mehr.

*English: [README.md](README.md)*

## Aufbau

| Baustein | Was es ist | Wann |
|---|---|---|
| **`secscan.py`** | Schneller statischer Scanner, 70+ Regeln, Git-Historie, SARIF für GitHub Code Scanning | bei jedem Commit / in CI / als erster Blick |
| **KI-Audit** | Die 198-Punkte-Checkliste als fertiger Prompt bzw. Skill für Claude Code oder Codex (liest Code, verfolgt Datenflüsse, schreibt Bericht) | vor Releases, bei neuen Projekten |
| **rsa-watch** | Mitgelieferter Skill von [rsa-watch](https://github.com/chrisfusillo/rsa-watch): Wo hängt das Projekt an RSA-2048 und was, wenn es brechbar würde? | Crypto-Inventur |

Der Scanner findet das *billig Erkennbare* in Sekunden. Berechtigungslogik, Mandantentrennung oder Logikfehler
beurteilt nur das KI-Audit. Beides zusammen nutzen.

## Schnellstart

```sh
git clone https://github.com/algebrainx/Security-Scanner.git
python Security-Scanner/secscan.py /pfad/zu/deinem/projekt
```

Braucht Python 3.8+ und optional `git`. Kein `pip install`. Läuft unter Windows, macOS und Linux.

## Die wichtigsten Befehle

| Ziel | Befehl |
|---|---|
| Aktuellen Ordner scannen | `python secscan.py` |
| Anderes Repo scannen | `python secscan.py pfad/zum/repo` |
| **Ganze Git-Historie** mitprüfen (findet längst gelöschte Secrets) | `python secscan.py --history` |
| Bericht speichern | `python secscan.py -o report.md` (auch `.json`, `.sarif`) |
| **Leaks vor dem Commit stoppen** | `python secscan.py hook` |
| **In GitHub-CI einbauen** | `python secscan.py ci` |
| **KI-Tiefenaudit** (Claude Code / Codex) | `python secscan.py prompt` → dem Agenten sagen: *„Lies SECURITY-AUDIT-PROMPT.md und führe das Audit aus."* |
| Skills `/security-audit` und `/rsa-watch` installieren | `python secscan.py skill` (`--agent codex` oder `both`) |
| Alle Regeln anzeigen | `python secscan.py rules` |

Exit-Code `1`, wenn es einen Fund ab `--fail-on` gibt (Standard `high`) – passt in jede Pipeline.

### Empfohlener Ablauf für ein neues Projekt

```sh
python secscan.py --history        # 1. Schnelltriage inkl. Historie
python secscan.py hook             # 2. neue Leaks beim Commit stoppen
python secscan.py ci               # 3. dauerhaft in CI prüfen
python secscan.py skill            # 4. dann in Claude Code: /security-audit
```

## Was erkannt wird

Secrets (AWS, GitHub, Stripe, OpenAI/Anthropic, Private Keys, DB-URLs mit Passwort, hart codierte Passwörter, `.env`/`.pem`
im Repo) · SQL-/Command-Injection, `eval`, unsichere Deserialisierung, XSS-Senken · JWT-Schwächen, offenes CORS,
Cookie-Flags, Tokens im `localStorage`, abgeschaltete TLS-Prüfung · Docker/Compose (Root, privileged, offene DB-Ports,
Default-Passwörter), Terraform, nginx · GitHub Actions (`pull_request_target`, ungepinnte Actions, Script-Injection) ·
Android/iOS/Firebase-Konfiguration · fehlende Lockfiles · RSA-Inventur. Vollständig: `python secscan.py rules`.
Die Nummern verweisen auf [docs/CHECKLIST-198.md](docs/CHECKLIST-198.md).

## Ergebnisse richtig lesen

* Funde sind **Hinweise aus Mustererkennung**, kein Beweis. Im Code prüfen. „Keine Funde" heißt **nicht** „sicher".
* Secret-Werte werden überall **maskiert** (erste 4, letzte 2 Zeichen).
* Treffer in `tests/`, `examples/`, `*.example` werden eine Stufe herabgestuft.
* **Echtes Secret gefunden? Zuerst rotieren.** Aus dem Code löschen reicht nicht – es bleibt in der Git-Historie.

**Fehlalarme unterdrücken:** `secscan:ignore` als Kommentar in der Zeile · Pfade in `.secscanignore` (eine Glob-Zeile pro Eintrag) ·
`--exclude`, `--min-severity`, `--fail-on`, `--disable COD-007,CFG-002` (Regeln per ID abschalten, siehe `secscan rules` oder `secscan rules --json`), `--no-rsa`.

**Bekannte Funde ausblenden (Baseline):** `python secscan.py --write-baseline .secscan-baseline.json` einmal ausführen und committen, danach
`python secscan.py --baseline .secscan-baseline.json`: bekannte Funde (Fingerprint aus Regel-ID + Datei + maskiertem Snippet, ohne Zeilennummer, ohne Secret-Werte)
werden ausgeblendet, nur neue Funde bestimmen den Exit-Code. Funktioniert mit `--history` und `--staged`; Details in der englischen README.

## KI-Audit

`skills/security-audit/references/audit-prompt.md` ist ein ausführlicher Prompt: erst Bedrohungsmodell, dann alle 198 Punkte
(Sicherheit, Datenbanken, verteilte Systeme, Caching, Queues, Netzwerk, Betrieb, Monitoring, Deployment) plus 31 Zusatzpunkte
für KI-generierten Code (Prompt Injection, Tool-Missbrauch, Mandantentrennung, Denial of Wallet, CI/CD-Missbrauch …).
Der Agent muss jeden Befund verifizieren, Secrets maskieren, darf **nichts ändern** und schreibt
`doku/security/SECURITY-AUDIT-<Datum>.md` + `.json`. Liegt `secscan-report.json` im Repo-Root, nutzt er sie als Vorarbeit.

## RSA-Readiness

`python secscan.py skill` installiert zusätzlich [rsa-watch](https://github.com/chrisfusillo/rsa-watch) (MIT, von Chris Fusillo) –
siehe [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Aufruf: `/rsa-watch` (Claude Code) bzw. `$rsa-watch` (Codex).
Die eingebauten `RSA-*`-Regeln sind nur eine schnelle Inventur.

## Grenzen

Zeilenbasierte Regex-Erkennung: keine Datenflussanalyse, keine CVE-Abfrage für Abhängigkeiten (dafür `pip-audit`, `npm audit`,
`osv-scanner`, `trivy`, `gitleaks` ergänzen). Dateien über 1,5 MB und Binärdateien werden übersprungen; `--history` prüft
höchstens 2000 Commits. Der Scanner verändert nie deinen Code.

## Lizenz

MIT © 2026 algebrainx. Enthaltener Skill `rsa-watch`: MIT © 2026 Chris Fusillo.
