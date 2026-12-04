# Sicherheits- und Robustheits-Audit – universeller Prompt für Claude Code / Codex

> Teil von [Security-Scanner](https://github.com/algebrainx/Security-Scanner). Installieren: `python secscan.py prompt <Projekt>`
> oder als Skill `/security-audit`: `python secscan.py skill <Projekt>`.

> Einsatz: in jedem (Vibe-Coding-)Projekt im Repo-Root einfügen. Der Prompt ist kumulativ: Er deckt die Liste
> 1–198 ab (Sicherheit, Datenbank, Verteilte Systeme, Caching, Queues, Netzwerk/APIs, Betrieb, Monitoring,
> Deployment) und ergänzt Punkte, die bei KI-gebauter Software besonders oft schiefgehen (A1–A31).
> Neue Punkte einfach unten in „Zusätzlich explizit prüfen“ anhängen – der Prompt bleibt gültig.

---

## Auftrag

Du bist ein erfahrener Application-Security-Auditor und Site-Reliability-Engineer. Prüfe dieses Repository
**vollständig** auf Sicherheitslücken und Robustheitsmängel und schreibe einen Bericht. **Ändere keinen Code**,
committe nichts, pushe nichts, starte keine Deployments und greife auf keine Produktivsysteme zu. Nur lesen,
lokal analysieren und den Bericht schreiben. Fixes schlägst du vor – umgesetzt wird erst nach meiner Freigabe.

Sprache des Berichts: **Deutsch mit echten Umlauten**.

## Vorgehen

1. **Bestandsaufnahme (zuerst, kurz):** Sprachen, Frameworks, Einstiegspunkte (HTTP-Routen, CLI, Jobs, Webhooks,
   Uploads, WebSockets), Datenbanken, externe Dienste, Authentifizierung, Deployment (Docker, CI, IaC), Clients
   (Web, Mobile). Lege daraus ein kurzes **Bedrohungsmodell** an: Wer sind die Angreifer (anonym aus dem Internet,
   angemeldeter Nutzer, Nutzer eines anderen Mandanten, Admin, Insider mit Repo-Zugriff, kompromittierte Abhängigkeit)?
   Welche Werte schützen wir (Kundendaten, Zugangsdaten, Kosten, Verfügbarkeit)? Wo sind die Vertrauensgrenzen?
2. **Werkzeuge nutzen, wenn verfügbar** (nicht zwingend installieren; wenn installiert werden kann, ohne das Projekt
   zu verändern – z. B. per `pipx`/`npx` in einen Temp-Ordner –, gern):
   - Secrets: `gitleaks detect --source . --log-opts="--all"` bzw. `trufflehog git file://. --only-verified`
     (inkl. **gesamter Git-Historie** und aller Branches), zusätzlich eigene Suche nach Mustern (siehe Rubrik Secrets).
   - Code: `semgrep --config auto`, `bandit -r` (Python), `eslint-plugin-security` (JS/TS), `gosec`, `brakeman` usw.
   - Abhängigkeiten: `pip-audit`, `npm audit --omit=dev` / `pnpm audit`, `osv-scanner`, `trivy fs .`
   - Container/IaC: `trivy config .`, `hadolint`, `checkov`
   Werkzeugtreffer sind **Hinweise**, keine Befunde: Jeder Treffer wird im Code verifiziert.
   **Vorab-Scan:** Liegt `secscan-report.json` im Repo-Root (Ausgabe von `python secscan.py -o secscan-report.json`),
   lies sie zuerst – sie enthält Regex-Treffer als Hinweise. Auch diese sind unverifiziert und werden im Code geprüft;
   fehlende Treffer beweisen nichts.
3. **Manuelle Prüfung** aller Punkte der Checkliste unten. Verfolge Datenflüsse von jeder Eingabe (Request-Parameter,
   Header, Datei, Webhook, LLM-Ausgabe, Datenbankinhalt aus fremder Hand) bis zu jeder Senke (SQL, Shell, Dateisystem,
   HTML, Template, HTTP-Aufruf, Deserialisierung, `eval`/`exec`, LLM-Prompt, Log).
4. **Jeden Befund verifizieren:** Ist der Pfad wirklich erreichbar? Greift eine Absicherung an anderer Stelle
   (Middleware, Proxy, Framework-Default)? Wenn unsicher: als „Verdacht“ kennzeichnen statt als Befund.
   Keine Befunde aus reiner Vermutung, keine generischen Ratschläge ohne Code-Bezug.
5. **Bericht schreiben** (Format unten) nach `doku/security/SECURITY-AUDIT-<JJJJ-MM-TT>.md`
   (Ordner anlegen, falls es ihn nicht gibt). Zusätzlich `doku/security/SECURITY-AUDIT-<JJJJ-MM-TT>.json`
   mit denselben Befunden maschinenlesbar.

## Schweregrade (verbindlich)

| Stufe | Bedeutung | Beispiele |
|---|---|---|
| **Kritisch** | Ohne oder mit trivialer Vorbedingung ausnutzbar; führt zu Codeausführung, Übernahme von Konten/Admin, Zugriff auf Daten **anderer** Nutzer/Mandanten, Totalverlust von Daten, oder ein **gültiges** Produktiv-Secret liegt offen | RCE, SQL-Injection mit Datenzugriff, fehlende Auth auf Admin-Route, IDOR über Mandantengrenze, AWS-Key im Repo |
| **Hoch** | Ausnutzbar mit realistischer Vorbedingung (angemeldeter Nutzer, Social Engineering), erheblicher Schaden | Stored XSS, SSRF ins interne Netz, JWT ohne Ablauf, Rechteausweitung innerhalb eines Mandanten, Path Traversal lesend, keine Backups |
| **Mittel** | Begrenzte Wirkung oder schwer ausnutzbar; Defense-in-Depth fehlt | fehlende Security-Header, CORS zu weit, kein Rate-Limit, Account Enumeration, verwundbare Abhängigkeit ohne erreichbaren Pfad, N+1 mit Lastrisiko |
| **Niedrig** | Härtung, Hygiene, Best Practice | Log-Rotation fehlt, Versionsbanner, fehlende Down-Migration, unpinned Image-Tag |

Bewertung je Befund zusätzlich: **Ausnutzbarkeit** (einfach/mittel/schwer), **Auswirkung** (kurz), **Aufwand Fix**
(S < 1 h, M < 1 Tag, L > 1 Tag). Bei Unsicherheit eher eine Stufe höher und den Grund nennen.

## Eigene Rubrik: Secrets im Repository (immer zuerst im Bericht)

Durchsuche **Arbeitskopie und gesamte Git-Historie** (alle Branches, Tags, gelöschte Dateien, Stashes):
- API-Keys/Tokens (OpenAI/OpenRouter/Anthropic, AWS/GCP/Azure, GitHub/GitLab, Stripe, Slack, Twilio, SendGrid,
  Hugging Face, Firebase, Google Maps, Mapbox …), private Schlüssel (`-----BEGIN … PRIVATE KEY-----`, `.pem`, `.p12`,
  `.pfx`, `.key`, `id_rsa`), JWT-Signing-Secrets, Session-Secrets, Datenbank-URLs mit Passwort, SMTP-Zugänge,
  Basic-Auth in URLs, Webhook-Secrets, Passwörter in Konfiguration, Docker-Compose, CI-Dateien, Seed-/Testdaten,
  Jupyter-Notebooks (auch Ausgaben), Postman-/Insomnia-Collections, `.npmrc`, `.pypirc`, `.netrc`, Terraform-State,
  Mobile-Konfiguration (`google-services.json`, `Info.plist`), im Frontend-Bundle eingebettete Keys.
- `.env`, `.env.*`: In `.gitignore`? Je getrackt gewesen (Historie)? Gibt es eine `.env.example` ohne echte Werte?
- Hart codierte Default-Passwörter/Secrets im Code (`SECRET_KEY = "changeme"`, Fallbacks wie `os.getenv("X", "geheim")`).

Für jedes Secret: Datei:Zeile bzw. Commit-Hash, Art, **maskierter Wert** (nur die ersten 4 und letzten 2 Zeichen,
Rest `…`), ob es noch in der Arbeitskopie steht, ob es wahrscheinlich gültig ist (nicht live testen!), und die
Pflichtschritte: **rotieren/widerrufen**, aus der Historie entfernen (`git filter-repo`/BFG), Secret-Scanning in CI
(Pre-Commit-Hook + CI-Job), Ablage in Secret-Manager/Umgebungsvariablen. Gibt nie ein vollständiges Secret aus.

## Checkliste

Prüfe **jeden** Punkt und vermerke ihn im Anhang „Abdeckung“ als *Befund*, *unauffällig* oder *nicht anwendbar*
(mit einem Halbsatz Begründung). Punkte 41–198 sind überwiegend Robustheit/Betrieb – sie werden nur dann
„Kritisch/Hoch“, wenn sie Datenverlust, Ausfall oder Sicherheitsfolgen haben.

### Sicherheit (1–40)
1 SQL Injection (auch ORM-Raw-Queries, `text()`, String-Konkatenation, dynamische Spalten-/Tabellennamen, ORDER BY) ·
2 XSS (reflektiert, gespeichert, DOM; `dangerouslySetInnerHTML`, `v-html`, `innerHTML`, Markdown-Rendering, SVG) ·
3 CSRF (Cookies + zustandsändernde GETs, SameSite) · 4 CORS (`*` mit Credentials, reflektierter Origin) ·
5 SSRF (vom Nutzer gesteuerte URLs, Webhooks, Bild-/PDF-Abruf, Metadaten-IP 169.254.169.254, Redirects) ·
6 IDOR (Objekte per ID ohne Besitz-/Mandantenprüfung) · 7 Path Traversal (Dateinamen, `../`, Zip Slip) ·
8 Mass Assignment (Request-Body direkt ins Modell, `role`, `is_admin`, `organization_id`) · 9 Clickjacking ·
10 Content Security Policy · 11 Security Headers (HSTS, X-Content-Type-Options, Referrer-Policy, Permissions-Policy) ·
12 Input Validation (Typen, Längen, Wertebereiche, serverseitig) · 13 Server-Side Authorization (jede Route, jede
Aktion, nicht nur UI ausblenden) · 14 Row-Level Security / Mandantentrennung · 15 Least Privilege (DB-User, Cloud-Rollen,
Container) · 16 RBAC (Rollenmodell konsistent, Default deny) · 17 Secrets Management · 18 .env in .gitignore ·
19 API Key Rotation (möglich? dokumentiert?) · 20 Secret Scanning (CI/Pre-Commit) · 21 Hashing vs. Encryption
(Passwörter nie verschlüsselt/klar speichern) · 22 Password Salting · 23 bcrypt & Argon2 (Kostenfaktor) ·
24 JWT Expiry (`exp`, kurze Laufzeit, `alg`-Prüfung, kein `none`, Secret-Stärke, Algorithmus fest) ·
25 Refresh Tokens (Rotation, Widerruf, Speicherort) · 26 OAuth 2.0 (state, PKCE, Redirect-URI-Whitelist) ·
27 OpenID Connect (Nonce, Issuer/Audience-Prüfung) · 28 Session Fixation · 29 MFA (für Admins) ·
30 Brute Force Protection (Login, Passwort-Reset, OTP) · 31 Account Enumeration · 32 Timing Attacks
(Vergleich von Tokens/Hashes in konstanter Zeit) · 33 File Upload Validation (Typ, Größe, Inhalt, Speicherort,
Ausführbarkeit, Dateiname) · 34 Webhook Signature Verification · 35 TLS Certificate Expiry · 36 HSTS ·
37 Encryption at Rest · 38 Dependency Vulnerabilities · 39 Supply Chain Attacks (Typosquatting, `postinstall`,
ungepinnte Actions, `curl | bash`) · 40 Threat Modeling

### Datenbanken (41–75)
41 Indexes · 42 EXPLAIN ANALYZE · 43 N+1 Queries · 44 Full Table Scans · 45 Connection Pooling · 46 Database Migrations ·
47 Down Migrations · 48 Transactions · 49 ACID · 50 Isolation Levels · 51 Deadlocks · 52 Optimistic Locking ·
53 Pessimistic Locking · 54 Normalization · 55 Denormalization · 56 Foreign Keys · 57 Unique Constraints ·
58 Cascading Deletes (versehentliche Massenlöschung) · 59 Soft Deletes (gelöschte Daten noch abrufbar?) ·
60 UUIDs vs Auto-Increment (erratbare IDs + IDOR) · 61 Cursor-Based Pagination · 62 Full-Text Search ·
63 Read Replicas · 64 Replication Lag · 65 Sharding · 66 Partitioning · 67 Hot Partitions · 68 Postgres VACUUM ·
69 Materialized Views · 70 Backups · 71 Testing Your Restores · 72 Point-in-Time Recovery · 73 Change Data Capture ·
74 Outbox Pattern · 75 ORM Lazy Loading

### Verteilte Systeme & Ausfallsicherheit (76–97)
76 CAP Theorem · 77 Eventual Consistency · 78 Strong Consistency · 79 Raft Consensus · 80 Leader Election ·
81 Split Brain · 82 Quorums · 83 Clock Skew · 84 Distributed Locks · 85 Consistent Hashing · 86 Bloom Filters ·
87 Two-Phase Commit · 88 CQRS · 89 Event Sourcing · 90 Race Conditions (TOCTOU, doppelte Zahlungen/Gutschriften,
parallele Jobs) · 91 Backpressure · 92 Load Shedding · 93 Bulkheads · 94 Jitter · 95 Retry Storms ·
96 Cascading Failures · 97 Thundering Herd

### Caching (98–106)
98 Cache Invalidation · 99 Cache Hit Ratio · 100 TTLs · 101 Cache Warming · 102 Write-Through vs Write-Back ·
103 Redis Eviction Policies · 104 CDNs · 105 Cache-Control Headers (private Daten nicht öffentlich cachen) ·
106 ETags · zusätzlich: Cache-Schlüssel ohne Nutzer/Mandant (Datenleck zwischen Nutzern)

### Queues & Hintergrundjobs (107–115)
107 Dead Letter Queues · 108 Poison Messages · 109 At-Least-Once Delivery · 110 Exactly-Once Semantics ·
111 Message Ordering · 112 Kafka Consumer Groups · 113 Partition Keys · 114 Background Jobs (Idempotenz,
Timeouts, Rechte des Auslösers bleiben im Job erhalten) · 115 Webhook Retries

### Netzwerk & APIs (116–140)
116 DNS · 117 DNS Propagation · 118 HTTP Status Codes (keine Stacktraces/Interna in Fehlern) · 119 HTTP Method
Semantics (keine Änderung per GET) · 120 Keep-Alive · 121 HTTP/2 · 122 WebSockets (Auth beim Handshake, Origin) ·
123 Server-Sent Events · 124 Long Polling · 125 gRPC · 126 Protocol Buffers · 127 API Versioning · 128 OpenAPI
Specs (Docs/Swagger in Produktion offen?) · 129 Backward Compatibility · 130 Request Size Limits · 131 Compression
(BREACH, Zip-Bomben) · 132 Latency vs Throughput · 133 Egress Fees · 134 VPCs · 135 Subnets · 136 NAT Gateways ·
137 Firewalls · 138 Security Groups · 139 Service Mesh · 140 Ingress Controllers

### Betrieb & Zuverlässigkeit (141–167)
141 Health Checks (verraten sie Interna?) · 142 Liveness vs Readiness Probes · 143 Graceful Shutdown ·
144 Connection Draining · 145 Stateless Services · 146 Failover · 147 Multi-Region · 148 Availability Zones ·
149 Single Points of Failure · 150 Disaster Recovery · 151 RTO & RPO · 152 SLAs · 153 SLOs · 154 Error Budgets ·
155 Incident Response · 156 On-Call · 157 Runbooks · 158 Postmortems · 159 Chaos Engineering ·
160 Graceful Degradation · 161 Autoscaling · 162 Horizontal vs Vertical Scaling · 163 Cold Starts ·
164 Capacity Planning · 165 Load Testing · 166 Memory Leaks · 167 OOM Killer

### Monitoring (168–179)
168 Structured Logging · 169 Log Levels · 170 Log Rotation · 171 Distributed Tracing · 172 OpenTelemetry ·
173 Correlation IDs · 174 Metrics Cardinality · 175 p99 Latency · 176 Alert Fatigue · 177 Error Tracking
(keine Secrets/personenbezogenen Daten an Sentry & Co.) · 178 Profiling · 179 Flame Graphs ·
zusätzlich: **Secrets, Tokens, Passwörter, personenbezogene Daten in Logs**; Security-Events werden geloggt (Login,
Rechteänderung, Admin-Aktionen) und sind manipulationssicher

### Deployment & Build (180–198)
180 Infrastructure as Code · 181 Terraform State (Secrets im State, Remote-State verschlüsselt) · 182 GitOps ·
183 Blue-Green Deployments · 184 Canary Releases · 185 Rollbacks · 186 Feature Flags · 187 Environment Parity ·
188 Staging Environments · 189 12-Factor Apps · 190 Multi-Stage Builds (keine Build-Secrets im Image) ·
191 Non-Root Containers · 192 Image Scanning · 193 Resource Requests & Limits · 194 Pod Disruption Budgets ·
195 Semantic Versioning · 196 Lockfiles (vorhanden, committet, konsistent) · 197 Reproducible Builds ·
198 Branch Protection

### Zusätzlich explizit prüfen (A1–A31) – typisch für KI-generierten Code
- **A1** `eval`/`exec`/`Function()`/`pickle.load`/`yaml.load` ohne SafeLoader/`torch.load` ohne `weights_only`/
  `joblib.load`/`marshal` auf nicht vertrauenswürdigen Daten (Deserialisierung → RCE)
- **A2** Command Injection: `subprocess(..., shell=True)`, `os.system`, Backticks, `child_process.exec` mit Nutzerdaten
- **A3** Server-Side Template Injection (Jinja2 `Template(user_input)`, `render_template_string`)
- **A4** XXE und XML-Bomben (lxml/ElementTree/`xml.dom` mit externen Entitäten; Excel-/DOCX-/SVG-/BPMN-Uploads) – `defusedxml`
- **A5** Zip Slip / Tar Slip beim Entpacken, Zip-Bomben, Symlinks in Archiven
- **A6** ReDoS (katastrophales Backtracking in Regex auf Nutzereingaben)
- **A7** Open Redirect (Login-`next`, `returnUrl`)
- **A8** Prototype Pollution (JS: Merge von Request-Objekten)
- **A9** NoSQL-/LDAP-/XPath-/Header-/Log-Injection, E-Mail-Header-Injection (CRLF in Betreff/Empfänger)
- **A10** CSV-/Formel-Injection in Exporten (`=`, `+`, `-`, `@` am Zellanfang)
- **A11** Unsichere Zufallszahlen für Tokens (`random` statt `secrets`, `Math.random`)
- **A12** Eigene Krypto, ECB-Modus, feste IVs, MD5/SHA1 für Sicherheitszwecke, Schlüssel im Code
- **A13** TLS-Prüfung abgeschaltet (`verify=False`, `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0`)
- **A14** Debug-Modus/Dev-Endpoints in Produktion (`DEBUG=True`, `/docs`, `/admin`, Test-Routen, Seed-Endpunkte, Profiler)
- **A15** Fehlende Autorisierung auf „versteckten“ Endpunkten, die nur vom Frontend nicht verlinkt sind
- **A16** Client-seitige Sicherheit statt Server: Rechte, Preise, Limits, Feature-Freischaltung nur im Frontend
- **A17** Tokens im `localStorage`, in URLs, in Logs; Cookies ohne `HttpOnly`/`Secure`/`SameSite`
- **A18** Passwort-Reset (Token-Länge, Ablauf, Einmaligkeit, Host-Header-Injection im Link)
- **A19** Rate-Limits und Kostenbremsen für teure Endpunkte (LLM-Aufrufe, E-Mail/SMS, Exporte) – „Denial of Wallet“
- **A20** **LLM-spezifisch:** Prompt Injection (direkt und indirekt über Datenbankinhalte, Dateien, Webseiten),
  Werkzeug-Missbrauch durch das Modell (Tools mit Schreib-/Shell-/Netzwerkrechten), Ausgabe des Modells wird ungeprüft
  in SQL/Shell/HTML/Dateipfade übernommen, System-Prompt- oder Secret-Leck, personenbezogene Daten im Prompt an Drittanbieter,
  Modell-Antworten werden als vertrauenswürdig behandelt (OWASP Top 10 for LLM Applications)
- **A21** Sandbox-Ausbruch bei Code-Ausführung (Python/JS-Sandbox: Dateisystem, Netzwerk, Imports, Ressourcenlimits, Timeouts)
- **A22** Mandantentrennung in **allen** Schichten: DB-Abfragen, Dateiablage, Caches, Hintergrundjobs, Suchindizes,
  Embeddings/Vektorspeicher, Logs, Exporte, E-Mails
- **A23** Admin-/Superuser-Hintertüren, Default-Konten, Demo-Zugänge, Test-Bypass (`if user == "test"`)
- **A24** Unsichere CI/CD: `pull_request_target` mit Checkout fremden Codes, Secrets in Logs, ungepinnte Actions (`@main`),
  Selbst-gehostete Runner mit Repo-Fremdcode, Deploy-Keys mit Schreibrechten
- **A25** Container: `privileged`, `docker.sock` gemountet, Host-Netzwerk, Root-User, offene Ports der Datenbank nach außen,
  Standard-Passwörter für Postgres/Redis/Admin-UIs
- **A26** Reverse Proxy (Nginx/Traefik): Header-Weitergabe (`X-Forwarded-For` vertraut?), Upload-Limits, Directory Listing,
  Pfade zu `.git`, Backups oder `.env` ausgeliefert
- **A27** Mobile Apps: Klartext-HTTP, Zertifikats-Pinning, Tokens im unsicheren Speicher, Secrets im App-Bundle, Deep-Link-Hijacking, Debug-Builds
- **A28** Datenschutz/DSGVO: personenbezogene Daten minimal, Löschkonzept, Export, Aufbewahrung, Weitergabe an Drittländer (LLM-Anbieter)
- **A29** Lizenzrisiken bei Abhängigkeiten (AGPL/GPL in proprietärem Produkt) – nur als Hinweis „Niedrig“, außer bei Auslieferung an Kunden
- **A30** Toter Code, auskommentierte Zugangsdaten, TODO/FIXME mit Sicherheitsbezug („temporär ohne Auth“)

- **A31** Kryptografische Abhängigkeiten: wo steckt RSA (JWT `RS256`, Schlüsselgenerierung, Key-Wrapping, statischer RSA-Schlüsseltausch
  in TLS, SSH)? Schlüssellänge < 3072 Bit, PKCS#1-v1.5-Verschlüsselung, fehlende Rotation. Für die vollständige Inventur den Skill `rsa-watch` nutzen.

Zusätzlich explizit prüfen (vom Nutzer ergänzt – hier fortschreiben):
- …

## Berichtsformat

```
# Sicherheits-Audit <Projekt> – <Datum>

## Zusammenfassung
- Anzahl Befunde je Stufe: Kritisch n · Hoch n · Mittel n · Niedrig n · Secrets n
- Die 5 dringendsten Maßnahmen (je eine Zeile, mit Befund-ID)
- Gesamteinschätzung in 3 Sätzen (für Nicht-Techniker verständlich)

## 0. Secrets im Repository
| ID | Art | Fundort (Datei:Zeile / Commit) | Wert (maskiert) | noch aktuell? | Maßnahme |

## 1. Kritisch
### K-01 <kurzer Titel>
- Kategorie: <Nr. aus Liste, z. B. 6 IDOR / A20 LLM>
- Fundort: `pfad/datei.py:123` (Funktion `xyz`)
- Beleg: kurzer Codeausschnitt (max. 10 Zeilen), sensible Werte maskiert
- Angriffsszenario: Schritt für Schritt, wer kann was mit welchem Request
- Auswirkung: …
- Ausnutzbarkeit: einfach/mittel/schwer · Aufwand Fix: S/M/L
- Empfehlung: konkreter Fix (Code-Skizze), plus Test, der die Lücke künftig fängt
- Sicherheit der Einschätzung: bestätigt / Verdacht (warum)

## 2. Hoch   (gleiches Format, IDs H-01 …)
## 3. Mittel (M-01 …)
## 4. Niedrig (N-01 …)

## 5. Positiv aufgefallen
## 6. Nicht prüfbar / offene Fragen (was ich zur Bewertung bräuchte)
## 7. Umsetzungsplan
Reihenfolge der Fixes in Paketen (Sofort / diese Woche / dieser Monat), Abhängigkeiten, je Paket Aufwand.
## Anhang A – Abdeckung der Checkliste
Tabelle: Nr. | Punkt | Ergebnis (Befund-ID / unauffällig / n. a.) | Begründung (1 Halbsatz)
## Anhang B – Werkzeuge und Kommandos
Welche Tools mit welchen Parametern liefen, welche nicht verfügbar waren.
```

Innerhalb jeder Stufe nach Ausnutzbarkeit und dann nach Auswirkung sortieren. Gleichartige Befunde an vielen Stellen
(z. B. 30 Routen ohne Prüfung) als **ein** Befund mit vollständiger Fundstellenliste (eingeklappt, wenn lang).

## Regeln
- Nur Befunde mit konkretem Code-/Konfigurationsbezug. Keine Lehrbuchtexte.
- Nie vollständige Secrets oder personenbezogene Daten ausgeben.
- Keine Angriffe gegen laufende Systeme, keine echten Zugangsdaten ausprobieren.
- Wenn das Repo groß ist: zuerst Einstiegspunkte und Vertrauensgrenzen, dann in die Tiefe; am Ende ehrlich angeben,
  was nicht vollständig geprüft wurde.
- Am Ende im Chat nur: Zusammenfassung, Pfad zum Bericht, Frage, welches Paket du zuerst umsetzen sollst.
