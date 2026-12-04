---
name: security-audit
description: Run a full read-only security and robustness audit of the current repository (secrets, injection, auth, config, CI/CD, containers, LLM risks, 198-point checklist) and write a report to doku/security/. Use when asked for a security audit, security review, or to find insecure code and bad configuration.
license: MIT
metadata:
  version: "0.1.0"
---

# Security Audit

Read `references/audit-prompt.md` completely and follow it exactly. It defines the scope, the severity scale,
the 198-point checklist (plus A1–A31), the verification rules and the report format.

Key rules (details in the prompt):

- Read-only: never change code, commit, push, deploy or touch production systems.
- Never print a full secret; mask all but the first 4 and last 2 characters.
- Every finding needs file:line evidence and must be verified in the code; mark uncertain ones as "Verdacht".
- If `secscan-report.json` exists in the repository root, read it first as a list of hints, not as findings.
- Write the report to `doku/security/SECURITY-AUDIT-<YYYY-MM-DD>.md` and `.json`. In chat, give only the summary,
  the report path, and ask which fix package to implement first.
