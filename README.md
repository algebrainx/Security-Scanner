# Security-Scanner

**One command to find leaked secrets, insecure code and bad configuration in any repository.**
Zero dependencies, one Python file, runs offline. Built for the kind of mistakes that fast, AI-assisted
("vibe-coded") projects tend to ship: committed `.env` files, hard-coded keys, `verify=False`, `shell=True`,
open CORS, root containers, risky GitHub Actions, and more.

*Deutsch: [README.de.md](README.de.md)*

```text
$ python secscan.py
secscan 0.1.0 - 218 files scanned in ./my-app

CRITICAL SEC-002  GitHub token  (1)
    backend/config.py:60   GITHUB_TOKEN = os.environ.get(...) or "gith…0v"
    fix: Revoke/rotate the credential now, remove it from the code and from git history ...
HIGH     COD-007  TLS certificate verification disabled  (2)
    app/client.py:14   requests.get(url, verify=False)
MEDIUM   CFG-002  Database/cache port published on all interfaces  (1)
    docker-compose.yml:9   - "5432:5432"
...
Summary: critical 1 | high 3 | medium 5 | low 7
```

Two layers, one repo:

| Layer | What it is | When |
|---|---|---|
| **`secscan.py`** | Fast static scanner, 65+ rules, git-history scan, SARIF for GitHub code scanning | every commit / CI / first look |
| **AI audit** | The 198-point checklist as a ready-to-use prompt/skill for Claude Code or Codex (reads code, follows data flows, writes a report) | before releases, on new projects |
| **rsa-watch** | Bundled [rsa-watch](https://github.com/chrisfusillo/rsa-watch) skill: where does the project depend on RSA-2048 and what if it became breakable? | readiness / crypto inventory |

The scanner finds the *cheap-to-detect* problems in seconds. It cannot judge authorization logic, tenant
isolation or business flaws - that is what the AI audit is for. Use both.

## Quick start

```sh
git clone https://github.com/algebrainx/Security-Scanner.git
python Security-Scanner/secscan.py /path/to/your/project
```

Requires Python 3.8+ and (optionally) `git`. No `pip install`. Works on Windows, macOS and Linux.

## Everyday commands

| Goal | Command |
|---|---|
| Scan the current folder | `python secscan.py` |
| Scan another repo | `python secscan.py path/to/repo` |
| Include the **whole git history** (finds secrets you already deleted) | `python secscan.py --history` |
| Save a report | `python secscan.py -o report.md` (`.json`, `.sarif` also work) |
| **Block leaked secrets before commit** | `python secscan.py hook` |
| **Add to GitHub CI** (with code-scanning upload) | `python secscan.py ci` |
| **AI deep audit** (Claude Code / Codex) | `python secscan.py prompt` → then tell the agent: *"Read SECURITY-AUDIT-PROMPT.md and run the audit."* |
| Install `/security-audit` and `/rsa-watch` skills | `python secscan.py skill` (`--agent codex` or `both`) |
| List all rules | `python secscan.py rules` |

Exit code is `1` when a finding at or above `--fail-on` (default `high`) exists, so it drops into any pipeline.

### Recommended workflow for a new project

```sh
python secscan.py --history        # 1. quick triage, including history
python secscan.py hook             # 2. stop new leaks at commit time
python secscan.py ci               # 3. keep checking in CI
python secscan.py skill            # 4. then in Claude Code: /security-audit
```

## What it detects

| Area | Examples | Checklist items |
|---|---|---|
| **Secrets** | AWS, GitHub, Slack, Stripe, OpenAI/Anthropic/OpenRouter, Google, SendGrid, Hugging Face keys, private keys, JWTs, DB URLs with passwords, hard-coded `password = "..."`, `getenv("X", "fallback-secret")`, committed `.env`/`.pem`/`.tfstate` | 17-20 |
| **Injection & unsafe execution** | SQL built from strings, `eval`/`exec`, `pickle`/`yaml.load`/`torch.load`, `shell=True`, `os.system`, template injection, XSS sinks, XXE, Zip Slip | 1, 2, A1-A5 |
| **Auth & web** | JWT `none`/no-verify, open CORS, cookie flags off, tokens in `localStorage`, open redirects, mass assignment, weak hashes for passwords, predictable tokens, TLS verification off | 3, 4, 21-25, A7, A11-A13, A17 |
| **Containers & infra** | root containers, `privileged`, `docker.sock`, exposed DB ports, default DB passwords, `:latest` images, secrets in `ENV`/`ARG`, `curl \| sh`, open Terraform security groups/buckets, nginx autoindex/old TLS | 134-138, 190-193, A25, A26 |
| **CI/CD** | `pull_request_target`, `write-all`, unpinned actions, script injection via `${{ github.event... }}` | 39, 198, A24 |
| **Mobile & Firebase** | cleartext traffic, debuggable builds, ATS off, open Firestore rules | 13, 14, A27 |
| **Hygiene** | missing lockfiles, unpinned requirements, `.gitignore` without `.env`, security `TODO`s | 18, 196, A30 |
| **RSA inventory** | RS256/PS256, RSA key generation & sizes, RSA-OAEP/PKCS#1, ssh-rsa, static-RSA TLS suites | A31 |

The checklist numbers refer to [docs/CHECKLIST-198.md](docs/CHECKLIST-198.md), the same list the AI audit works through.

## Reading the results

* Findings are **hints from pattern matching**, not proof. Verify in the code. A clean run does **not** mean the project is secure.
* Secret values are always **masked** (first 4 and last 2 characters) in every output.
* Hits in `tests/`, `examples/`, `*.example` files are downgraded one level; generic credential rules are skipped in example files.
* **Found a real secret? Rotate it first.** Deleting it from the code does not help - it stays in git history (`--history` shows where).

### Silencing false positives

* Per line: add `secscan:ignore` in a comment on that line.
* Per path: list globs in a `.secscanignore` file in the repo root (one per line, `dir/` for folders).
* Known findings in bulk: a [baseline file](#baseline-hide-known-findings-fail-only-on-new-ones).
* Per run: `--exclude "legacy/*"`, `--min-severity medium`, `--fail-on critical`, `--disable COD-007,CFG-002` (skip rules by id, see `secscan rules` or `secscan rules --json`), `--no-rsa`.

### Baseline: hide known findings, fail only on new ones

Adopting the scanner on an old codebase? Record what is there today and fail only on what comes later:

```sh
python secscan.py --history --write-baseline .secscan-baseline.json   # once; commit the file
python secscan.py --history --baseline .secscan-baseline.json         # CI / daily use
```

* Each finding gets a stable fingerprint: a hash of **rule id + file path + the whitespace-normalised, masked snippet**. Line numbers and commit ids are not part of it, so adding code above a finding or finding the same leaked line in another commit keeps it matched. Secret values are never stored (the snippet is already masked before hashing, and the file lists only fingerprint, rule id, file and count).
* The baseline hides up to the recorded number of copies of a fingerprint; an extra copy, a finding in another file (including a renamed file) or a changed line counts as new. Findings that are fixed simply disappear from the baseline's effect.
* The report says how many findings were suppressed and how many are new (`meta.baseline` in JSON). The exit code (`--fail-on`) looks at the new findings only. `--write-baseline` itself exits 0.
* Works together with `--history` and `--staged` (a baseline written with `--staged` only contains staged findings; use the same flags when writing and reading). The RSA inventory is informational and not baselined. The GitHub Action takes a `baseline:` input.
* Re-run `--write-baseline` to accept new findings deliberately; review the diff of the baseline file in code review.

## The AI audit

`skills/security-audit/references/audit-prompt.md` is a long, battle-tested prompt: threat model first, then every
item of the 198-point checklist (security, databases, distributed systems, caching, queues, networking, operations,
monitoring, deployment) plus 31 extra checks typical for AI-generated code (prompt injection, tool abuse, tenant
isolation, denial-of-wallet, CI/CD abuse ...). The agent must verify each finding, mask secrets, never change code,
and write `doku/security/SECURITY-AUDIT-<date>.md` + `.json`. It is written in German; `--lang en` makes the agent
report in English.

If `secscan-report.json` exists in the repo root (`python secscan.py -o secscan-report.json`), the audit reads it first as a head start.

## RSA readiness (rsa-watch)

`python secscan.py skill` installs [rsa-watch](https://github.com/chrisfusillo/rsa-watch) (MIT, by Chris Fusillo) next to the
audit skill - see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and the
[example report](docs/RSA-READINESS.example.md). Ask your agent for `/rsa-watch` (Claude Code) or `$rsa-watch` (Codex).
The built-in `RSA-*` rules are only a quick inventory; rsa-watch does the real exposure analysis.

## GitHub Action

```yaml
- uses: actions/checkout@v4
  with: { fetch-depth: 0 }
- uses: algebrainx/Security-Scanner@v0.1.0
  with:
    fail-on: high
    history: "true"
```

Findings appear in the job summary and under *Security → Code scanning*. `python secscan.py ci` writes this workflow for you.

## Limitations

* Line-based regex matching: no data-flow analysis, no dependency CVE lookup. Pair it with `pip-audit`, `npm audit`,
  `osv-scanner`, `trivy` and `gitleaks` where available (the AI audit prompt tells the agent to use them).
* Files over 1.5 MB and binary files are skipped. With `--history`, at most 2000 commits are inspected.
* Report only; it never changes your code.

## Development

```sh
python -m unittest discover -s tests -v
python secscan.py .   # the repo scans itself in CI
```

Adding a rule is one `rule(...)` call in `secscan.py`; tests build their fixtures at runtime, so no fake secrets live in the repo.

## Docker

A ready-made image is published on the GitHub Container Registry:

```sh
docker run --rm -v "$PWD:/work" ghcr.io/algebrainx/security-scanner .
```

The image contains only Python and this tool, runs as a non-root user and needs no network access.

**Windows:** in PowerShell write `${PWD}` instead of `$PWD`. In Git Bash set `MSYS_NO_PATHCONV=1` and mount `$(pwd -W)`, otherwise Docker may mount an empty folder.
Build it yourself with `docker build -t security-scanner .`.

## License

MIT © 2026 algebrainx. Bundled `rsa-watch` skill: MIT © 2026 Chris Fusillo.
