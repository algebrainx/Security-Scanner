#!/usr/bin/env python3
"""secscan - a zero-dependency security scanner for source repositories.

Finds leaked secrets, insecure code patterns, bad configuration (Docker, CI/CD,
nginx, Terraform, mobile) and inventories RSA usage. Works on any repository,
needs only Python 3.8+.

    python secscan.py                 scan the current directory
    python secscan.py path/to/repo    scan another repository
    python secscan.py --help          everything else

Findings are hints from static pattern matching, not proof. Verify them in the
code, or hand the repository to an AI auditor with `python secscan.py prompt`.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import fnmatch
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

__version__ = "0.1.0"
REPO_URL = "https://github.com/algebrainx/Security-Scanner"
HERE = Path(__file__).resolve().parent

SEVERITIES = ["critical", "high", "medium", "low", "info"]
RANK = {s: i for i, s in enumerate(SEVERITIES)}

SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "env", "__pycache__", ".tox", ".mypy_cache",
    ".pytest_cache", ".next", ".nuxt", "dist", "build", "target", "coverage", ".gradle",
    ".idea", ".vscode", "Pods", ".dart_tool", "bower_components", ".terraform",
}
SKIP_FILES = ("*.lock", "package-lock.json", "pnpm-lock.yaml", "*.min.js", "*.min.css", "*.map",
              "poetry.lock", "go.sum", "*.svg", "*.snap")
DOC_GLOBS = ("*.md", "*.rst", "*.txt", "*.adoc")
TEST_PARTS = {"test", "tests", "__tests__", "spec", "fixtures", "fixture", "examples", "example",
              "samples", "sample", "docs", "doc", "mocks", "testdata"}
EXAMPLE_HINT = re.compile(r"\.(?:example|sample|template|dist|defaults?)(?:\.|$)", re.I)
MAX_BYTES = 1_500_000

PY = ("*.py",)
JS = ("*.js", "*.jsx", "*.ts", "*.tsx", "*.mjs", "*.cjs", "*.vue", "*.svelte", "*.html", "*.htm")
PHP = ("*.php",)
CODE = PY + JS + PHP + ("*.rb", "*.java", "*.kt", "*.go", "*.cs", "*.rs", "*.swift", "*.dart", "*.scala")
CONFIGISH = ("*.py", "*.env", ".env*", "*.yml", "*.yaml", "*.toml", "*.cfg", "*.ini", "dockerfile*", "*.dockerfile")


@dataclass
class Rule:
    id: str
    sev: str
    title: str
    pattern: Optional[re.Pattern]
    fix: str
    ref: str
    globs: Tuple[str, ...] = ()
    neg: Optional[re.Pattern] = None
    neg_on: str = "line"          # line | match | value
    secret: bool = False
    group: int = 0                # capture group holding the secret value
    kind: str = "code"            # secret | code | config | dep | rsa
    docs: bool = False            # also apply to markdown/text files
    generic: bool = False         # dropped in example/sample files


@dataclass
class Finding:
    rule: Rule
    file: str
    line: int
    snippet: str
    sev: str
    note: str = ""
    commit: str = ""


RULES: List[Rule] = []


def rule(id, sev, title, pat, fix, ref, globs=(), neg=None, neg_on="line", secret=False, group=0,
         kind="code", docs=False, generic=False, flags=0):
    RULES.append(Rule(id, sev, title, re.compile(pat, flags) if pat else None, fix, ref,
                      tuple(g.lower() for g in globs), re.compile(neg, re.I) if neg else None,
                      neg_on, secret, group, kind, docs or secret, generic))


PLACEHOLDER = (r"(?:^|[^a-z])(?:your|dein|example|sample|placeholder|xxx+|dummy|redacted|insert|replace|fake)|"
               r"^\*+$|^<|^\$|^\{|^%|^#")

# ---------------------------------------------------------------- secrets (checklist 17-20)
SECRET_FIX = ("Revoke/rotate the credential now, remove it from the code and from git history "
              "(git filter-repo / BFG), load it from env or a secret manager, add secret scanning to CI/pre-commit.")
rule("SEC-001", "critical", "AWS access key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", SECRET_FIX, "17,20", secret=True, kind="secret")
rule("SEC-002", "critical", "GitHub token", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{50,}\b", SECRET_FIX, "17,20", secret=True, kind="secret")
rule("SEC-003", "critical", "Private key in repository", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----", SECRET_FIX, "17,20", secret=True, kind="secret")
rule("SEC-004", "critical", "Slack token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b", SECRET_FIX, "17,20", secret=True, kind="secret")
rule("SEC-005", "critical", "Stripe live key", r"\b[sr]k_live_[A-Za-z0-9]{16,}\b", SECRET_FIX, "17,20", secret=True, kind="secret")
rule("SEC-006", "high", "Google API key", r"\bAIza[0-9A-Za-z_\-]{35}\b", SECRET_FIX + " Restrict the key by referrer/app in the console.", "17,20", secret=True, kind="secret")
rule("SEC-007", "critical", "LLM provider API key (OpenAI/Anthropic/OpenRouter)", r"\bsk-ant-[A-Za-z0-9_\-]{30,}|\bsk-or-v1-[A-Za-z0-9]{32,}|\bsk-(?:proj-)?(?=[A-Za-z0-9_\-]*\d)[A-Za-z0-9_\-]{40,}", SECRET_FIX + " Leaked LLM keys cause direct cost (denial of wallet).", "17,A19", secret=True, kind="secret")
rule("SEC-008", "critical", "SendGrid API key", r"\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}\b", SECRET_FIX, "17,20", secret=True, kind="secret")
rule("SEC-009", "high", "Hugging Face token", r"\bhf_[A-Za-z0-9]{34,}\b", SECRET_FIX, "17,20", secret=True, kind="secret")
rule("SEC-010", "medium", "JSON Web Token in source", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", "Check whether the token is still valid; remove it and revoke the session/key that issued it.", "24,17", secret=True, kind="secret")
rule("SEC-011", "high", "Database/broker URL with embedded password",
     r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql)://[^\s:/@'\"`]+:([^\s@'\"`]{3,})@",
     SECRET_FIX, "17", secret=True, group=1, kind="secret", neg=r"^(?:password|pass|pwd|secret|changeme|example|x+|\*+|<[^>]*>|\$\{?[^}]*\}?|\{[^}]*\}|%s|%\([^)]*\)s)$", neg_on="value")
rule("SEC-012", "high", "Credentials in URL (basic auth)", r"\bhttps?://[^\s:/@'\"`]+:([^\s@'\"`/]{3,})@[\w.-]+", SECRET_FIX, "17", secret=True, group=1, kind="secret",
     neg=r"^(?:password|pass|pwd|secret|changeme|example|x+|\*+|<[^>]*>|\$\{?[^}]*\}?|\{[^}]*\})$", neg_on="value")
rule("SEC-013", "high", "Hard-coded credential assignment",
     r"""(?i)\b[\w.-]*(?:password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret)[\w.-]*["']?\s*[:=]\s*["']([^"'\s$<>{}()\[\]]{8,})["']""",
     SECRET_FIX, "17,A23", secret=True, group=1, kind="secret", generic=True, neg=PLACEHOLDER, neg_on="value")
rule("SEC-014", "high", "Hard-coded fallback secret (env var default)",
     r"""(?i)(?:getenv|environ\.get)\(\s*["'][^"']*(?:secret|passw|token|api_?key)[^"']*["']\s*,\s*["'][^"']{4,}["']|process\.env\.\w*(?:SECRET|PASSWORD|TOKEN|API_?KEY)\w*\s*(?:\|\||\?\?)\s*["'][^"']{4,}["']""",
     "Remove the fallback; fail at startup when the secret is missing.", "17,A23", kind="secret", generic=True, docs=False)
rule("SEC-015", "high", "npm/pip auth token in config", r"(?i)(?:_authToken|_auth|password)\s*=\s*(?!\$\{)[A-Za-z0-9_\-./+=]{12,}", SECRET_FIX, "17,39", globs=(".npmrc", ".pypirc", "pip.conf", ".netrc"), kind="secret", secret=True)

# ---------------------------------------------------------------- code (checklist 1-34, A1-A30)
rule("COD-001", "high", "eval/exec on dynamic input (code injection)", r"(?<![\w.])(?:eval|exec)\s*\(|\bnew\s+Function\s*\(", "Never evaluate dynamic strings. Use ast.literal_eval / JSON / a lookup table. If a model produced the string, treat it as untrusted.", "A1,A20", globs=PY + JS + PHP, neg=r"literal_eval|\.eval\(|model\.eval|#\s*nosec|//\s*nosemgrep")
rule("COD-002", "high", "Unsafe deserialization (pickle/yaml/torch/joblib)", r"\b(?:pickle|cPickle|dill|marshal|joblib|shelve)\.loads?\(|\byaml\.(?:unsafe_load|load)\((?![^)]*Safe)|\btorch\.load\((?![^)]*weights_only\s*=\s*True)|\bunserialize\(",
     "Use JSON, yaml.safe_load, torch.load(weights_only=True). Never deserialize data from users, files or networks you do not control.", "A1", globs=PY + PHP)
rule("COD-003", "high", "Command injection (shell=True / os.system / exec with interpolation)",
     r"subprocess\.\w+\([^)]*shell\s*=\s*True|\bos\.(?:system|popen)\s*\(|\bexec(?:Sync)?\s*\(\s*(?:`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+|[A-Za-z_]\w*\s*\+)|\b(?:shell_exec|passthru|proc_open)\s*\(\s*\$",
     "Pass an argument list without a shell (subprocess.run([..]) / execFile) and validate every argument.", "A2", globs=CODE)
rule("COD-004", "high", "SQL built from strings (SQL injection)",
     r"""\.(?:execute|executemany|raw|text|read_sql(?:_query)?)\(\s*(?:f["']|["'][^"']*["']\s*(?:%\s|\+|\.format\()|[A-Za-z_]\w*\s*\+)""",
     "Use parameterized queries / ORM bindings; never concatenate user input, also not for ORDER BY or table names (allow-list those).", "1", globs=PY)
rule("COD-005", "high", "SQL built from strings (SQL injection)",
     r"""\.(?:query|execute|raw|\$queryRawUnsafe|\$executeRawUnsafe|whereRaw|orderByRaw)\(\s*(?:`[^`]*\$\{|["'][^"']*["']\s*\+|\w+\s*\+\s*["'])|\$(?:queryRawUnsafe|executeRawUnsafe)\(""",
     "Use placeholders ($1 / ?) or tagged templates; allow-list dynamic identifiers.", "1", globs=JS)
rule("COD-006", "high", "SQL built from request input (PHP)", r"""(?i)\b(?:mysqli?_query|->query|->exec)\s*\([^;]*\$_(?:GET|POST|REQUEST|COOKIE)|\$_(?:GET|POST|REQUEST)\b[^;]*\b(?:system|shell_exec|eval|passthru|include|require)\b""", "Use prepared statements (PDO) and never pass request data to shell/include.", "1,A2", globs=PHP)
rule("COD-007", "high", "TLS certificate verification disabled",
     r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*[=:]\s*[\"']?0|InsecureSkipVerify\s*:\s*true|CURLOPT_SSL_VERIFY(?:PEER|HOST)\s*,\s*(?:false|0)|strict-ssl\s*=\s*false|_create_unverified_context",
     "Keep verification on; add the private CA to the trust store instead of disabling checks.", "A13,35", neg=r"nosec|nosemgrep")
rule("COD-008", "medium", "Debug mode / dev settings enabled", r"\bDEBUG\s*=\s*True\b|app\.run\([^)]*debug\s*=\s*True|\bFLASK_DEBUG\s*=\s*1|\bNODE_ENV\s*[=:]\s*[\"']?development", "Drive debug from the environment, default to off, and never ship it to production.", "A14", globs=CONFIGISH, neg=r"environ|getenv|process\.env|config\(|env\(")
rule("COD-009", "medium", "Predictable random for tokens/secrets",
     r"(?i)(?=.*(?:token|secret|passw|otp|session|nonce|salt|reset|api_?key)).*(?:\brandom\.(?:random|randint|choice|choices|getrandbits|randrange)\(|Math\.random\(\))",
     "Use secrets.token_urlsafe() / crypto.randomBytes() / crypto.getRandomValues().", "A11", globs=PY + JS)
rule("COD-010", "high", "MD5/SHA-1 used for passwords", r"(?i)(?=.*(?:passw|pwd)).*(?:\b(?:md5|sha1)\s*\(|createHash\(\s*[\"'](?:md5|sha1)[\"']|hashlib\.(?:md5|sha1))", "Use argon2id or bcrypt with a proper cost factor; never fast hashes.", "21,22,23", globs=CODE)
rule("COD-011", "low", "Weak hash or cipher mode (MD5/SHA-1/ECB)", r"\bhashlib\.(?:md5|sha1)\(|createHash\(\s*[\"'](?:md5|sha1)[\"']|MessageDigest\.getInstance\(\s*\"(?:MD5|SHA-?1)\"|AES\.MODE_ECB|AES/ECB|\bDES(?:ede)?\b[\"'/]", "Use SHA-256+/HMAC and AEAD modes (GCM/ChaCha20-Poly1305). Fine for non-security checksums.", "A12", globs=CODE, neg=r"passw|pwd|usedforsecurity\s*=\s*False")
rule("COD-012", "medium", "XSS sink (raw HTML injection)", r"\.(?:inner|outer)HTML\s*=|insertAdjacentHTML\(|document\.write\(|dangerouslySetInnerHTML|\bv-html\b|\|\s*safe\b|\bmark_safe\(|bypassSecurityTrust\w+\(", "Prefer textContent / auto-escaped templates; sanitize with DOMPurify when HTML is unavoidable.", "2", globs=JS + PY + PHP, neg=r"innerHTML\s*=\s*(?:\"\"|''|``)\s*;?")
rule("COD-013", "high", "JWT verification weakened", r"""algorithms?\s*[=:]\s*\[[^\]]*["']none["']|verify_signature["']?\s*:\s*False|jwt\.decode\([^)]*verify\s*=\s*False|ignoreExpiration\s*:\s*true|verify_exp["']?\s*:\s*False|\balg["']?\s*:\s*["']none["']""", "Pin the algorithm, always verify signature and exp/aud/iss, use short lifetimes.", "24,25", globs=CODE)
rule("COD-014", "medium", "CORS allows any origin", r"""Access-Control-Allow-Origin["']?\s*[:,=]\s*["']\*|allow_origins\s*=\s*\[\s*["']\*|\borigin\s*:\s*["']\*["']|\bcors\(\s*\)|CORS_(?:ORIGIN_)?ALLOW_ALL(?:_ORIGINS)?\s*=\s*True|AllowAnyOrigin\(\)""", "Allow-list exact origins; never combine * with credentials; do not reflect the Origin header.", "4", globs=CODE + ("*.conf", "*.yml", "*.yaml", "*.json"))
rule("COD-015", "medium", "Cookie flags disabled", r"(?i)\b(?:secure|httponly|http_only|session_cookie_secure|session_cookie_httponly|csrf_cookie_secure)\b[\"']?\s*[:=]\s*(?:False|false)\b", "Set Secure, HttpOnly and SameSite=Lax/Strict on session cookies.", "A17,3", globs=PY + JS + PHP + ("*.yml", "*.yaml", "*.toml"))
rule("COD-016", "medium", "Auth token stored in localStorage/sessionStorage", r"""(?i)(?:localStorage|sessionStorage)\.setItem\(\s*["'][^"']*(?:token|jwt|session|auth|secret)""", "Prefer HttpOnly cookies; XSS can read web storage.", "A17", globs=JS)
rule("COD-017", "medium", "Open redirect from request input", r"(?i)redirect\(\s*(?:request\.(?:args|GET|values|form|query_params)|req\.(?:query|body|params))", "Allow-list redirect targets or only accept relative paths.", "A7", globs=PY + JS + PHP)
rule("COD-018", "medium", "Template rendered from string (SSTI)", r"render_template_string\(|\bTemplate\(\s*(?:request|user|input|data|body)", "Render only static template files; pass user data as context variables.", "A3", globs=PY)
rule("COD-019", "low", "XML parsing without defusedxml (XXE/XML bomb)", r"^\s*(?:from|import)\s+xml\.(?:etree|dom|sax)|\blxml\b.*\betree\b", "Use defusedxml or disable entity resolution, especially for uploads (xlsx/docx/svg).", "A4", globs=PY)
rule("COD-020", "low", "Archive extraction (Zip/Tar Slip)", r"\.extractall\(", "Validate member paths before extracting; limit size and count (zip bombs).", "A5,7", globs=PY)
rule("COD-021", "low", "Security-related TODO/FIXME", r"(?i)\b(?:TODO|FIXME|HACK|XXX)\b.*\b(?:auth\w*|permission|csrf|sanitiz\w*|validat\w*|secur\w*|password|token|temporary|temp|bypass)\b|\b(?:without|no|skip|disable|bypass)\s+auth", "Resolve or track security TODOs; temporary auth bypasses tend to ship.", "A30,A23", globs=CODE, docs=False)
rule("COD-022", "medium", "chmod 777", r"chmod\s+(?:-R\s+)?0?777\b|os\.chmod\([^)]*0o?777", "Grant the narrowest permissions; fix ownership instead of opening world-write.", "15")
rule("COD-023", "medium", "Pipe-to-shell install (curl | sh)", r"(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b", "Download, verify checksum/signature, then run; pin versions.", "39,190", globs=("dockerfile*", "*.dockerfile", "*.sh", "*.yml", "*.yaml", "makefile"))
rule("COD-024", "medium", "Request body passed straight into model (mass assignment)", r"(?:create|update\w*|insert\w*|save|assign|bulk_create)\(\s*(?:req\.body|\*\*\s*request\.\w+|\{\s*\.\.\.req\.body)|Object\.assign\(\s*\w+\s*,\s*req\.body", "Pick allowed fields explicitly (DTO/serializer allow-list); never accept role/is_admin/tenant_id from clients.", "8", globs=PY + JS)
rule("COD-025", "medium", "Django ALLOWED_HOSTS wildcard", r"""ALLOWED_HOSTS\s*=\s*\[\s*["']\*["']""", "List the real hostnames.", "A14", globs=PY)
rule("COD-026", "medium", "Password reset/host header built from request Host", r"(?i)(?:reset|verify|invite)\w*(?:url|link)\w*\s*=.*(?:request\.(?:host|headers)|req\.(?:hostname|headers)|\$_SERVER\[.HTTP_HOST.\])", "Build links from a configured base URL, never from the Host header.", "A18", globs=CODE)

# ---------------------------------------------------------------- configuration (190-198, A24-A27)
rule("CFG-001", "high", "Privileged container / docker.sock / host network", r"privileged\s*:\s*true|/var/run/docker\.sock|network_mode\s*:\s*[\"']?host|hostNetwork\s*:\s*true|allowPrivilegeEscalation\s*:\s*true|runAsUser\s*:\s*0\b", "Drop privileges, do not mount the Docker socket, use user namespaces / dedicated networks.", "A25,15,191", globs=("*.yml", "*.yaml"), kind="config")
rule("CFG-002", "medium", "Database/cache port published on all interfaces", r"^\s*-\s*[\"']?(?:0\.0\.0\.0:)?(?:5432|3306|6379|27017|9200|5672|11211|1433)\s*:\s*\d+[\"']?\s*$", "Bind to 127.0.0.1 (127.0.0.1:5432:5432) or drop the port mapping and use the internal network.", "A25,137", globs=("*compose*.yml", "*compose*.yaml"), kind="config")
rule("CFG-003", "high", "Default/weak service password", r"""(?i)(?:POSTGRES_PASSWORD|MYSQL_ROOT_PASSWORD|MYSQL_PASSWORD|REDIS_PASSWORD|MONGO_INITDB_ROOT_PASSWORD|RABBITMQ_DEFAULT_PASS|ADMIN_PASSWORD|GRAFANA_ADMIN_PASSWORD)\s*[:=]\s*["']?(?:postgres|password|admin|root|123456|secret|changeme|test|1234|pass|qwerty)["']?\s*$|MYSQL_ALLOW_EMPTY_PASSWORD|POSTGRES_HOST_AUTH_METHOD\s*[:=]\s*trust""", "Inject strong random passwords from env/secret store; never ship defaults.", "A25,A23", globs=("*.yml", "*.yaml", ".env*", "*.env", "dockerfile*"), kind="config", generic=True)
rule("CFG-004", "high", "GitHub Actions: write-all permissions", r"permissions\s*:\s*write-all", "Set minimal `permissions:` per job (contents: read by default).", "A24", globs=(".github/workflows/*.yml", ".github/workflows/*.yaml"), kind="config")
rule("CFG-005", "medium", "GitHub Actions: pull_request_target", r"\bpull_request_target\b", "Never check out or run PR code with this trigger; it runs with secrets and a write token.", "A24", globs=(".github/workflows/*.yml", ".github/workflows/*.yaml"), kind="config")
rule("CFG-006", "medium", "GitHub Actions: action not pinned (@main/@master)", r"\buses\s*:\s*[\w./-]+@(?:main|master|latest|HEAD)\b", "Pin third-party actions to a full commit SHA.", "A24,39", globs=(".github/workflows/*.yml", ".github/workflows/*.yaml"), kind="config")
rule("CFG-007", "high", "GitHub Actions: script injection via event data", r"\$\{\{\s*github\.(?:event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.ref|head\.label)|comment\.body|review\.body|head_commit\.message|pages|commits)|head_ref)", "Pass event data through `env:` and quote it in the script instead of interpolating `${{ }}` into `run:`.", "A24", globs=(".github/workflows/*.yml", ".github/workflows/*.yaml"), kind="config")
rule("CFG-008", "medium", "nginx: directory listing / old TLS", r"\bautoindex\s+on\b|ssl_protocols[^;]*\b(?:SSLv3|TLSv1(?![.\d])|TLSv1\.1)\b", "Disable autoindex; allow TLS 1.2+ only.", "A26,36", globs=("*.conf", "nginx*"), kind="config")
rule("CFG-009", "medium", "Terraform: public/unencrypted resource", r"""(?i)cidr_blocks\s*=\s*\[[^\]]*["']0\.0\.0\.0/0["']|publicly_accessible\s*=\s*true|\bacl\s*=\s*["']public-read(?:-write)?["']|\b(?:storage_)?encrypted\s*=\s*false""", "Restrict CIDRs, keep databases private, encrypt storage.", "134,138,37", globs=("*.tf",), kind="config")
rule("CFG-010", "low", "Docker image uses :latest or ADD from URL", r"^\s*FROM\s+[\w./-]+:latest\b|^\s*ADD\s+https?://", "Pin image versions (ideally digests); use COPY plus checksum verification.", "192,39", globs=("dockerfile*", "*.dockerfile"), kind="config")
rule("CFG-011", "high", "Secret passed through Docker ENV/ARG", r"(?i)^\s*(?:ENV|ARG)\s+\w*(?:PASSWORD|SECRET|TOKEN|API_?KEY)\w*[= ]\s*[^\s$]", "Use build secrets (--mount=type=secret) or runtime env; ENV/ARG values are readable from the image.", "190", globs=("dockerfile*", "*.dockerfile"), kind="config")
rule("CFG-012", "high", "Firebase/Firestore rules open to everyone", r"""["']\.(?:read|write)["']\s*:\s*true|allow\s+(?:read|write)(?:\s*,\s*(?:read|write))*\s*:\s*if\s+true""", "Require auth and per-user/tenant checks in rules.", "13,14", globs=("*.rules", "*.json"), kind="config")
rule("CFG-013", "medium", "Android: cleartext traffic / debuggable", r"""usesCleartextTraffic\s*=\s*["']true|android:debuggable\s*=\s*["']true|android:allowBackup\s*=\s*["']true""", "Disable cleartext, debuggable and backup in release builds; use network security config.", "A27", globs=("androidmanifest.xml",), kind="config")
rule("CFG-014", "medium", "iOS: App Transport Security disabled", r"NSAllowsArbitraryLoads", "Remove the ATS exception or scope it to specific domains.", "A27", globs=("info.plist",), kind="config")
rule("CFG-015", "low", "Container image uses :latest tag", r"^\s*image\s*:\s*\S+:latest\b", "Pin image tags/digests; set securityContext (runAsNonRoot) and resource limits.", "191,193", globs=("*.yml", "*.yaml"), kind="config", neg=r"^\s*#")

# ---------------------------------------------------------------- file-level pseudo rules
FILE_RULES: Dict[str, Rule] = {}


def frule(id, sev, title, fix, ref, kind="config"):
    r = Rule(id, sev, title, None, fix, ref, kind=kind)
    FILE_RULES[id] = r
    RULES.append(r)
    return r


F_ENV = frule("FIL-001", "high", "Secret-bearing file committed to the repository",
              "Remove it from the repo and git history (git rm --cached + filter-repo), rotate everything inside, add it to .gitignore.", "18,17", "secret")
F_PEM = frule("FIL-002", "medium", "Key/certificate file committed (.pem)", "Confirm it is a public certificate; private keys must never be committed.", "17", "secret")
F_IGN = frule("FIL-003", "low", ".gitignore does not exclude .env files", "Add `.env` and `.env.*` (but keep `!.env.example`) to .gitignore.", "18")
F_DOCKUSER = frule("FIL-004", "medium", "Dockerfile runs as root (no USER instruction)", "Create an unprivileged user and add `USER app` before CMD/ENTRYPOINT.", "191")
F_LOCK = frule("FIL-005", "low", "Dependency manifest without lockfile", "Commit the lockfile and install with `npm ci` / `pip install --require-hashes` for reproducible builds.", "196,197", "dep")
F_PIN = frule("FIL-006", "low", "Unpinned Python requirements", "Pin exact versions (==) or use a lock tool (pip-tools, uv, poetry).", "196", "dep")

SECRET_FILE_NAMES = ("id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", ".netrc", ".pypirc", "terraform.tfstate",
                     "terraform.tfstate.backup", "credentials.json", "service-account*.json", "*.p12", "*.pfx",
                     "*.jks", "*.keystore", "*.kdbx", "*.key", "secrets.yml", "secrets.yaml", "*.tfvars")

# ---------------------------------------------------------------- RSA inventory (rsa-watch style, informational)
RSA_NOTE = "Informational inventory for post-quantum / RSA readiness; run the rsa-watch skill for a full analysis."
rule("RSA-001", "info", "RSA signatures (RS*/PS* JWT, RSASSA, *withRSA)", r"\b[\"']?(?:RS|PS)(?:256|384|512)[\"']?\b|RSASSA|RSA-PSS|(?i:sha\d+withrsa)", RSA_NOTE, "A31", kind="rsa", globs=CODE + ("*.yml", "*.yaml", "*.json", "*.toml", "*.conf", "*.env", ".env*", "*.tf"))
rule("RSA-002", "info", "RSA key generation / key size", r"RSA\.generate\(|generate_private_key\([^)]*public_exponent|modulusLength|rsa_keygen_bits|KeyPairGenerator\.getInstance\(\s*\"RSA\"|ssh-keygen[^\n]*-t\s+rsa|genrsa|\brsa:\d{4}\b|RSA_?(?:2048|3072|4096)\b|\brsa-?(?:2048|3072|4096)\b", RSA_NOTE, "A31", kind="rsa", flags=re.I)
rule("RSA-003", "info", "RSA encryption / key wrapping (OAEP, PKCS#1 v1.5)", r"RSA-OAEP|RSAES|RSA_PKCS1_(?:OAEP_)?PADDING|publicEncrypt|privateDecrypt|PKCS1_OAEP|RSA/ECB|RSA_AES_KEY_WRAP|rsaEncryption", RSA_NOTE, "A31", kind="rsa", globs=CODE + ("*.yml", "*.yaml", "*.json", "*.tf"))
rule("RSA-004", "info", "RSA in SSH/TLS configuration", r"\bssh-rsa\b|rsa-sha2-\d+|ECDHE-RSA|(?<![A-Z_])TLS_ECDHE_RSA|BEGIN RSA", RSA_NOTE, "A31", kind="rsa", globs=("*.conf", "*.yml", "*.yaml", "*.json", "*.tf", "*.pub", "*.sh", "*.py", "*.js", "*.ts", "*.go"))
rule("RSA-005", "medium", "Static RSA key exchange in TLS (no forward secrecy)", r"\bTLS_RSA_WITH_\w+|\bAES(?:128|256)-(?:GCM-)?SHA(?:256|384)?\b(?=.*RSA)", "Disable static-RSA cipher suites; use ECDHE with AEAD ciphers (TLS 1.2+/1.3).", "A31,36", kind="config", globs=("*.conf", "*.yml", "*.yaml", "*.json", "*.tf", "*.py", "*.js", "*.go", "*.java"))

SECRET_RULES = [r for r in RULES if r.secret and r.pattern]
RULE_BY_ID = {r.id: r for r in RULES}


# ============================================================================ helpers
def mask(value: str) -> str:
    return value[:4] + "…" + value[-2:] if len(value) >= 10 else value[:2] + "…"


def mask_line(line: str) -> str:
    out = line
    for r in SECRET_RULES:
        for m in r.pattern.finditer(line):
            try:
                val = m.group(r.group)
            except IndexError:
                val = m.group(0)
            if val and len(val) >= 6 and not val.startswith("-----BEGIN"):
                out = out.replace(val, mask(val))
    out = out.strip()
    return out if len(out) <= 170 else out[:167] + "..."


def run(cmd: List[str], cwd: Optional[str] = None) -> Tuple[int, bytes]:
    try:
        p = subprocess.run(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
        return p.returncode, p.stdout
    except (OSError, subprocess.SubprocessError):
        return 127, b""


def is_git(root: Path) -> bool:
    if not shutil.which("git"):
        return False
    code, out = run(["git", "-C", str(root), "rev-parse", "--is-inside-work-tree"])
    return code == 0 and out.strip() == b"true"


def git_files(root: Path, staged: bool) -> Tuple[List[str], set]:
    if staged:
        _, out = run(["git", "-C", str(root), "diff", "--cached", "--name-only", "--diff-filter=ACM", "-z"])
        files = [f for f in out.decode("utf-8", "replace").split("\0") if f]
        tracked = set(files)
    else:
        _, out = run(["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard"])
        files = sorted({f for f in out.decode("utf-8", "replace").split("\0") if f})
        _, t = run(["git", "-C", str(root), "ls-files", "-z"])
        tracked = {f for f in t.decode("utf-8", "replace").split("\0") if f}
    return files, tracked


def walk_files(root: Path) -> List[str]:
    out = []
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in SKIP_DIRS]
        for fn in fns:
            out.append(os.path.relpath(os.path.join(dp, fn), root).replace(os.sep, "/"))
    return sorted(out)


def load_ignore(root: Path, extra: Iterable[str]) -> List[str]:
    pats = list(extra)
    f = root / ".secscanignore"
    if f.is_file():
        for ln in f.read_text("utf-8", "replace").splitlines():
            ln = ln.strip()
            if ln and not ln.startswith("#"):
                pats.append(ln)
    return pats


def ignored(rel: str, pats: List[str]) -> bool:
    for p in pats:
        p = p.replace("\\", "/")
        if p.endswith("/"):
            if rel.startswith(p) or f"/{p}" in f"/{rel}":
                return True
        elif fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(rel.rsplit("/", 1)[-1], p) or rel.startswith(p.rstrip("/") + "/"):
            return True
    return False


def matches(globs: Tuple[str, ...], rel: str) -> bool:
    if not globs:
        return True
    low, base = rel.lower(), rel.lower().rsplit("/", 1)[-1]
    return any(fnmatch.fnmatch(low, g) or fnmatch.fnmatch(base, g) for g in globs)


def context(rel: str) -> str:
    parts = set(rel.lower().split("/")[:-1])
    if EXAMPLE_HINT.search(rel.rsplit("/", 1)[-1]):
        return "example"
    return "test" if parts & TEST_PARTS else ""


def downgrade(sev: str) -> str:
    return SEVERITIES[min(RANK[sev] + 1, RANK["low"])] if RANK[sev] < RANK["low"] else sev


def read_text(root: Path, rel: str, staged: bool) -> Optional[str]:
    try:
        if staged:
            code, data = run(["git", "-C", str(root), "show", f":{rel}"])
            if code != 0:
                return None
        else:
            p = root / rel
            if p.is_symlink() or not p.is_file() or p.stat().st_size > MAX_BYTES:
                return None
            data = p.read_bytes()
        if len(data) > MAX_BYTES or b"\0" in data[:4096]:
            return None
        return data.decode("utf-8", "replace")
    except OSError:
        return None


# ============================================================================ scanning
def check_line(r: Rule, line: str) -> Optional[re.Match]:
    m = r.pattern.search(line)
    if not m:
        return None
    if r.neg:
        if r.neg_on == "line" and r.neg.search(line):
            return None
        if r.neg_on == "match" and r.neg.search(m.group(0)):
            return None
        if r.neg_on == "value":
            try:
                v = m.group(r.group)
            except IndexError:
                v = m.group(0)
            if v and r.neg.search(v):
                return None
    return m


def scan_text(rel: str, text: str, rules: List[Rule]) -> List[Finding]:
    found: List[Finding] = []
    ctx = context(rel)
    is_doc = matches(DOC_GLOBS, rel)
    active = [r for r in rules if r.pattern and matches(r.globs, rel) and (r.docs or not is_doc)
              and not (ctx == "example" and r.generic)]
    if not active:
        return found
    for i, line in enumerate(text.splitlines(), 1):
        if "secscan:ignore" in line:
            continue
        long_line = len(line) > 2000
        for r in active:
            if long_line and not r.secret:
                continue
            if not check_line(r, line):
                continue
            sev = downgrade(r.sev) if ctx and r.kind != "rsa" else r.sev
            found.append(Finding(r, rel, i, mask_line(line), sev, note=f"{ctx} file" if ctx else ""))
    return found


def file_level(root: Path, files: List[str], tracked: set, git: bool, text_of) -> List[Finding]:
    out: List[Finding] = []
    names = set(files)
    for rel in files:
        base = rel.rsplit("/", 1)[-1]
        low = base.lower()
        if EXAMPLE_HINT.search(base) or context(rel) == "test":
            continue
        is_env = low == ".env" or (low.startswith(".env.") ) or low.endswith(".env")
        is_secret_file = any(fnmatch.fnmatch(low, g.lower()) for g in SECRET_FILE_NAMES)
        if (is_env or is_secret_file) and (not git or rel in tracked):
            note = "tracked by git" if git else "present (git status unknown - make sure it is ignored)"
            out.append(Finding(F_ENV, rel, 0, "", F_ENV.sev if git else "medium", note=note))
        elif low.endswith(".pem") and (not git or rel in tracked):
            out.append(Finding(F_PEM, rel, 0, "", F_PEM.sev))
        if low in ("dockerfile",) or low.startswith("dockerfile.") or low.endswith(".dockerfile"):
            txt = text_of(rel)
            if txt and re.search(r"^\s*FROM\s", txt, re.M) and not re.search(r"^\s*USER\s+(?!root\b|0\b)", txt, re.M | re.I):
                out.append(Finding(F_DOCKUSER, rel, 0, "", F_DOCKUSER.sev))
        if low == "package.json" and "node_modules/" not in rel:
            d = rel[: -len(base)]
            if not any(d + lk in names for lk in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock", "npm-shrinkwrap.json")):
                txt = text_of(rel) or ""
                if re.search(r'"(?:dependencies|devDependencies)"\s*:\s*\{\s*"', txt):
                    out.append(Finding(F_LOCK, rel, 0, "", F_LOCK.sev, note="no lockfile next to it"))
        if re.fullmatch(r"requirements(?:[-_.]\w+)?\.txt", low):
            txt = text_of(rel) or ""
            loose = [ln for ln in txt.splitlines() if ln.strip() and not ln.lstrip().startswith(("#", "-", "git+", "http"))
                     and not re.search(r"==|@|~=|===", ln)]
            if loose:
                out.append(Finding(F_PIN, rel, 0, f"{len(loose)} unpinned, e.g. {loose[0].strip()[:60]}", F_PIN.sev))
    if git and not staged_mode_flag[0]:
        gi = root / ".gitignore"
        txt = gi.read_text("utf-8", "replace") if gi.is_file() else ""
        if not re.search(r"^[^#!\n]*\.env\b", txt, re.M):
            out.append(Finding(F_IGN, ".gitignore", 0, "", F_IGN.sev, note="file missing" if not gi.is_file() else ""))
    return out


staged_mode_flag = [False]


def scan_history(root: Path, max_commits: int, ignore_pats: List[str]) -> List[Finding]:
    cmd = ["git", "-C", str(root), "log", "--all", "-p", "--no-color", "--unified=0", "--no-ext-diff",
           "-n", str(max_commits), "--format=@@commit %H"]
    try:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except OSError:
        return []
    found: List[Finding] = []
    seen = set()
    commit, path = "", ""
    assert p.stdout is not None
    for raw in p.stdout:
        line = raw.decode("utf-8", "replace").rstrip("\n")
        if line.startswith("@@commit "):
            commit = line[9:16]
        elif line.startswith("+++ "):
            path = line[6:] if line.startswith("+++ b/") else ""
        elif line.startswith("+") and path and not matches(SKIP_FILES, path) and not ignored(path, ignore_pats):
            body = line[1:]
            if len(body) > 2000 or "secscan:ignore" in body:
                continue
            ctx = context(path)
            for r in SECRET_RULES:
                if r.generic and ctx == "example":
                    continue
                if matches(r.globs, path) and check_line(r, body):
                    key = (r.id, path, mask_line(body))
                    if key in seen:
                        continue
                    seen.add(key)
                    sev = "critical" if RANK[r.sev] <= RANK["high"] and not r.generic else r.sev
                    found.append(Finding(r, path, 0, mask_line(body), downgrade(sev) if ctx else sev,
                                         note="in git history", commit=commit))
    p.wait()
    return found


def parse_rule_ids(values: Iterable[str]) -> set:
    """["cod-007, SEC-002", "CFG-002"] -> {"COD-007", "SEC-002", "CFG-002"}; unknown ids are an error."""
    known = {r.id for r in RULES}
    ids = set()
    for v in values:
        for part in v.split(","):
            part = part.strip().upper()
            if not part:
                continue
            if part not in known:
                raise ValueError(f"unknown rule id: {part} (see 'secscan rules')")
            ids.add(part)
    return ids


def scan(root: Path, args) -> Tuple[List[Finding], dict]:
    git = is_git(root)
    staged = bool(args.staged and git)
    staged_mode_flag[0] = staged
    if staged:
        files, tracked = git_files(root, True)
    elif git:
        files, tracked = git_files(root, False)
    else:
        files, tracked = walk_files(root), set()
    ign = load_ignore(root, args.exclude or [])
    files = [f for f in files if not ignored(f, ign) and not (set(f.split("/")[:-1]) & SKIP_DIRS)]

    cache: Dict[str, Optional[str]] = {}

    def text_of(rel):
        if rel not in cache:
            cache[rel] = read_text(root, rel, staged)
        return cache[rel]

    disabled = getattr(args, "disabled", set())
    rules = [r for r in RULES if r.pattern and r.id not in disabled and (args.rsa or r.kind != "rsa")]
    findings: List[Finding] = []
    scanned = 0
    for rel in files:
        if matches(SKIP_FILES, rel):
            continue
        txt = text_of(rel)
        if txt is None:
            continue
        scanned += 1
        findings += scan_text(rel, txt, rules)
        if len(cache) > 300:
            cache.clear()
    findings += [f for f in file_level(root, files, tracked, git, text_of) if f.rule.id not in disabled]
    if args.history and git and not staged:
        findings += scan_history(root, args.history_commits, ign)
    meta = {"root": str(root), "git": git, "files_total": len(files), "files_scanned": scanned,
            "staged": staged, "history": bool(args.history and git)}
    return findings, meta


# ============================================================================ output
COLORS = {"critical": "1;91", "high": "91", "medium": "93", "low": "96", "info": "90"}


def paint(s: str, code: str, on: bool) -> str:
    return f"\033[{code}m{s}\033[0m" if on else s


def group(findings: List[Finding]) -> List[Tuple[Rule, str, List[Finding]]]:
    g: Dict[str, List[Finding]] = {}
    for f in findings:
        g.setdefault(f.rule.id, []).append(f)
    out = []
    for rid, fs in g.items():
        sev = min((f.sev for f in fs), key=lambda s: RANK[s])
        out.append((fs[0].rule, sev, sorted(fs, key=lambda f: (f.file, f.line))))
    out.sort(key=lambda t: (RANK[t[1]], t[0].id))
    return out


def counts(findings: List[Finding]) -> Dict[str, int]:
    c = {s: 0 for s in SEVERITIES}
    for f in findings:
        if f.rule.kind != "rsa":
            c[f.sev] += 1
    return c


def loc(f: Finding) -> str:
    s = f.file + (f":{f.line}" if f.line else "")
    if f.commit:
        s += f" @{f.commit}"
    return s


def render_text(findings, meta, color, limit=4) -> str:
    out = [f"secscan {__version__} - {meta['files_scanned']} files scanned in {meta['root']}"
           + (" (staged)" if meta["staged"] else "") + ("" if meta["git"] else "  [not a git repo: .gitignore not applied]"), ""]
    sec = [t for t in group(findings) if t[0].kind != "rsa"]
    if not sec:
        out.append(paint("No findings. That is not proof of security - run `secscan.py prompt` for an AI audit.", "92", color))
    for rule_, sev, fs in sec:
        out.append(f"{paint(sev.upper().ljust(8), COLORS[sev], color)} {rule_.id}  {rule_.title}  ({len(fs)})")
        for f in fs[:limit]:
            out.append(f"    {loc(f)}" + (f"   {f.snippet}" if f.snippet else "") + (f"  [{f.note}]" if f.note else ""))
        if len(fs) > limit:
            out.append(f"    ... {len(fs) - limit} more (use -o report.md for the full list)")
        out.append(f"    fix: {rule_.fix}")
        out.append("")
    rsa = [t for t in group(findings) if t[0].kind == "rsa"]
    if rsa:
        out.append(paint("RSA inventory (informational)", "1", color))
        for rule_, _, fs in rsa:
            out.append(f"    {rule_.id} {rule_.title}: {len(fs)} hit(s), e.g. {loc(fs[0])}")
        out.append("")
    if meta.get("baseline"):
        b = meta["baseline"]
        out.append(f"Baseline {b['file']}: {b['suppressed']} known finding(s) suppressed, {b['new']} new.")
    c = counts(findings)
    out.append("Summary: " + " | ".join(paint(f"{s} {c[s]}", COLORS[s], color) for s in SEVERITIES[:4]))
    out.append("Next: AI deep audit -> python secscan.py prompt  |  details -> -o report.md  |  block commits -> python secscan.py hook")
    return "\n".join(out)


def render_md(findings, meta) -> str:
    c = counts(findings)
    now = _dt.date.today().isoformat()
    L = [f"# Security scan - {Path(meta['root']).name} - {now}", "",
         f"Scanner: [secscan]({REPO_URL}) {__version__} · files scanned: {meta['files_scanned']} · "
         f"git history: {'yes' if meta['history'] else 'no (use --history)'}", "",
         "> Static pattern matching. Every item is a **hint to verify in the code**, not proof. "
         "Absence of findings does not mean the project is secure.", "",
         "## Summary", "", "| Critical | High | Medium | Low |", "|---|---|---|---|",
         f"| {c['critical']} | {c['high']} | {c['medium']} | {c['low']} |", ""]
    if meta.get("baseline"):
        b = meta["baseline"]
        L += [f"Baseline `{b['file']}`: {b['suppressed']} known finding(s) suppressed, **{b['new']} new**.", ""]
    for title, kinds in (("Findings", None),):
        sec = [t for t in group(findings) if t[0].kind != "rsa"]
        L.append(f"## {title}")
        L.append("")
        if not sec:
            L += ["No findings.", ""]
        for rule_, sev, fs in sec:
            L += [f"### [{sev.upper()}] {rule_.id} - {rule_.title} ({len(fs)})", "",
                  f"- Checklist reference: {rule_.ref} (see docs/CHECKLIST-198.md)",
                  f"- Fix: {rule_.fix}", "- Locations:"]
            for f in fs[:40]:
                L.append(f"  - `{loc(f)}`" + (f" - `{f.snippet}`" if f.snippet else "") + (f" _({f.note})_" if f.note else ""))
            if len(fs) > 40:
                L.append(f"  - ... and {len(fs) - 40} more")
            L.append("")
    rsa = [t for t in group(findings) if t[0].kind == "rsa"]
    if rsa:
        L += ["## RSA inventory (informational)", "",
              "Where RSA shows up in code/config. Use the `rsa-watch` skill (`python secscan.py skill`) for exposure analysis.", "",
              "| Rule | What | Hits | First locations |", "|---|---|---|---|"]
        for rule_, _, fs in rsa:
            L.append(f"| {rule_.id} | {rule_.title} | {len(fs)} | " + ", ".join(f"`{loc(f)}`" for f in fs[:3]) + " |")
        L.append("")
    L += ["## What this scan does not cover", "",
          "Authorization logic, tenant isolation, business-logic flaws, data flows, runtime/cloud configuration, "
          "dependency CVEs and most of the operations checklist (items 41-198). Run the AI audit for these: "
          "`python secscan.py prompt` or the `/security-audit` skill.", ""]
    return "\n".join(L)


def render_json(findings, meta) -> str:
    return json.dumps({
        "tool": "secscan", "version": __version__, "meta": meta, "counts": counts(findings),
        "findings": [{"id": f.rule.id, "severity": f.sev, "kind": f.rule.kind, "title": f.rule.title,
                      "file": f.file, "line": f.line, "snippet": f.snippet, "note": f.note,
                      "commit": f.commit, "checklist": f.rule.ref, "fix": f.rule.fix}
                     for f in sorted(findings, key=lambda f: (RANK[f.sev], f.rule.id, f.file, f.line))],
    }, indent=2, ensure_ascii=False)


def render_sarif(findings, meta) -> str:
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    used = {f.rule.id: f.rule for f in findings}
    return json.dumps({
        "version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {"name": "secscan", "version": __version__, "informationUri": REPO_URL,
                                "rules": [{"id": r.id, "name": r.title, "shortDescription": {"text": r.title},
                                           "help": {"text": r.fix}} for r in used.values()]}},
            "results": [{"ruleId": f.rule.id, "level": level[f.sev],
                         "message": {"text": f"{f.rule.title}" + (f" ({f.note})" if f.note else "")},
                         "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.file},
                                                             "region": {"startLine": max(f.line, 1)}}}]}
                        for f in findings if f.rule.kind != "rsa"],
        }],
    }, indent=2)


# ============================================================================ baseline
BASELINE_VERSION = 1


def fingerprint(f: Finding) -> str:
    """Stable id of a finding: rule + file + whitespace-normalised *masked* snippet.

    No line number (edits above a finding must not change it) and no commit id
    (the same leaked line found in history stays the same finding). The snippet
    is already masked by mask_line(), so no secret value is ever hashed or stored.
    """
    snippet = re.sub(r"\s+", " ", f.snippet).strip()
    raw = "\0".join((f.rule.id, f.file.replace("\\", "/"), snippet))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def baseline_entries(findings: List[Finding]) -> List[dict]:
    seen: Dict[str, dict] = {}
    for f in findings:
        if f.rule.kind == "rsa":  # informational inventory, never fails a build
            continue
        e = seen.setdefault(fingerprint(f), {"fingerprint": fingerprint(f), "rule": f.rule.id,
                                             "file": f.file, "count": 0})
        e["count"] += 1
    return sorted(seen.values(), key=lambda e: (e["file"], e["rule"], e["fingerprint"]))


def write_baseline(path: str, findings: List[Finding]) -> int:
    entries = baseline_entries(findings)
    body = {"tool": "secscan", "baseline_version": BASELINE_VERSION, "findings": entries}
    Path(path).write_text(json.dumps(body, indent=2, ensure_ascii=False) + "\n", "utf-8")
    return sum(e["count"] for e in entries)


def load_baseline(path: str) -> Dict[str, int]:
    try:
        data = json.loads(Path(path).read_text("utf-8"))
        return {e["fingerprint"]: int(e.get("count", 1)) for e in data["findings"]}
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise ValueError(f"cannot read baseline {path}: {e}")


def apply_baseline(findings: List[Finding], known: Dict[str, int]) -> Tuple[List[Finding], int]:
    """Return (new findings, number suppressed). A known fingerprint hides up to
    its recorded count, so an additional copy of a known line shows up as new."""
    left = dict(known)
    new: List[Finding] = []
    suppressed = 0
    for f in sorted(findings, key=lambda f: (f.file, f.line, f.rule.id)):
        fp = fingerprint(f)
        if f.rule.kind != "rsa" and left.get(fp, 0) > 0:
            left[fp] -= 1
            suppressed += 1
        else:
            new.append(f)
    return new, suppressed


# ============================================================================ commands
def cmd_scan(a) -> int:
    root = Path(a.path).resolve()
    if not root.is_dir():
        print(f"secscan: not a directory: {root}", file=sys.stderr)
        return 2
    known: Optional[Dict[str, int]] = None
    if a.baseline and not a.write_baseline:
        try:
            known = load_baseline(a.baseline)
        except ValueError as e:
            print(f"secscan: {e}", file=sys.stderr)
            return 2
    try:
        a.disabled = parse_rule_ids(a.disable)
    except ValueError as e:
        print(f"secscan: {e}", file=sys.stderr)
        return 2
    findings, meta = scan(root, a)
    if a.write_baseline:
        n = write_baseline(a.write_baseline, findings)
        print(f"Baseline written: {a.write_baseline} ({n} finding(s)); only new findings will be reported from now on.",
              file=sys.stderr)
        known = load_baseline(a.write_baseline)
    if known is not None:
        findings, suppressed = apply_baseline(findings, known)
        meta["baseline"] = {"file": a.write_baseline or a.baseline, "suppressed": suppressed, "new": 0}
    floor = RANK[a.min_severity]
    findings = [f for f in findings if RANK[f.sev] <= floor or f.rule.kind == "rsa"]
    if known is not None:
        meta["baseline"]["new"] = len([f for f in findings if f.rule.kind != "rsa"])
    fmt = a.format
    if a.output:
        ext = Path(a.output).suffix.lower()
        fmt = {".md": "md", ".json": "json", ".sarif": "sarif"}.get(ext, fmt if fmt != "text" else "md")
        body = {"md": render_md, "json": render_json, "sarif": render_sarif}.get(fmt, render_md)(findings, meta)
        Path(a.output).write_text(body, "utf-8")
        if not a.quiet:
            print(render_text(findings, meta, sys.stdout.isatty() and not os.environ.get("NO_COLOR")))
        print(f"\nReport written: {a.output}")
    else:
        color = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
        if fmt == "json":
            print(render_json(findings, meta))
        elif fmt == "sarif":
            print(render_sarif(findings, meta))
        elif fmt == "md":
            print(render_md(findings, meta))
        elif not a.quiet or any(f.rule.kind != "rsa" and RANK[f.sev] <= RANK[a.fail_on if a.fail_on != "none" else "critical"] for f in findings):
            print(render_text(findings, meta, color))
    if a.fail_on == "none":
        return 0
    bad = [f for f in findings if f.rule.kind != "rsa" and RANK[f.sev] <= RANK[a.fail_on]]
    return 1 if bad else 0


def cmd_hook(a) -> int:
    root = Path(a.path).resolve()
    if not is_git(root):
        print("secscan: not a git repository", file=sys.stderr)
        return 2
    code, out = run(["git", "-C", str(root), "rev-parse", "--git-path", "hooks"])
    hooks = Path(out.decode().strip())
    hooks = hooks if hooks.is_absolute() else root / hooks
    hooks.mkdir(parents=True, exist_ok=True)
    hook = hooks / "pre-commit"
    if hook.exists() and not a.force:
        print(f"secscan: {hook} already exists (use --force to replace it)", file=sys.stderr)
        return 2
    script = Path(__file__).resolve().as_posix()
    hook.write_text('#!/bin/sh\n# installed by secscan - bypass once with: git commit --no-verify\n'
                    'PY=$(command -v python3 || command -v python)\n'
                    f'exec "$PY" "{script}" scan --staged --quiet --fail-on high --no-rsa .\n', "utf-8")
    hook.chmod(hook.stat().st_mode | stat.S_IEXEC)
    print(f"Pre-commit hook installed: {hook}\nCommits with high/critical findings in staged files are now blocked.")
    return 0


WORKFLOW = """name: Security scan
on:
  push:
    branches: [main, master]
  pull_request:
  schedule:
    - cron: "0 5 * * 1"
permissions:
  contents: read
  security-events: write
jobs:
  secscan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: algebrainx/Security-Scanner@v__VERSION__
        with:
          fail-on: high
          history: "true"
"""


def cmd_ci(a) -> int:
    dest = Path(a.path).resolve() / ".github" / "workflows" / "security-scan.yml"
    if dest.exists() and not a.force:
        print(f"secscan: {dest} already exists (use --force)", file=sys.stderr)
        return 2
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(WORKFLOW.replace("__VERSION__", __version__), "utf-8")
    print(f"Workflow written: {dest}\nIt fails the build on high/critical findings and uploads SARIF to GitHub code scanning.")
    return 0


def cmd_prompt(a) -> int:
    src = HERE / "skills" / "security-audit" / "references" / "audit-prompt.md"
    if not src.is_file():
        print("secscan: audit prompt not found next to secscan.py", file=sys.stderr)
        return 2
    text = src.read_text("utf-8")
    if a.lang == "en":
        text = text.replace("Sprache des Berichts: **Deutsch mit echten Umlauten**.",
                            "Report language: **English** (this prompt is written in German; answer in English).")
    dest = Path(a.path).resolve() / "SECURITY-AUDIT-PROMPT.md"
    if dest.exists() and not a.force:
        print(f"secscan: {dest} already exists (use --force)", file=sys.stderr)
        return 2
    dest.write_text(text, "utf-8")
    print(f"Written: {dest}\n\nNow open the project in Claude Code / Codex and say:\n"
          '  "Lies SECURITY-AUDIT-PROMPT.md und führe das Audit aus."\n'
          "Tip: run `python secscan.py -o secscan-report.json` first - the audit uses it as a head start.")
    return 0


def cmd_skill(a) -> int:
    targets = {"claude": [".claude/skills"], "codex": [".agents/skills"], "both": [".claude/skills", ".agents/skills"]}[a.agent]
    names = ["security-audit", "rsa-watch"]
    for t in targets:
        for n in names:
            src, dst = HERE / "skills" / n, Path(a.path).resolve() / t / n
            if not src.is_dir():
                print(f"secscan: missing {src}", file=sys.stderr)
                return 2
            if dst.exists():
                if not a.force:
                    print(f"skip (exists, use --force): {dst}")
                    continue
                shutil.rmtree(dst)
            shutil.copytree(src, dst)
            print(f"installed: {dst}")
    print("\nClaude Code: /security-audit and /rsa-watch   |   Codex: $security-audit and $rsa-watch")
    return 0


def cmd_rules(a) -> int:
    if getattr(a, "json", False):
        print(json.dumps([{"id": r.id, "severity": r.sev, "kind": r.kind, "title": r.title, "checklist": r.ref}
                          for r in sorted(RULES, key=lambda r: (RANK[r.sev], r.id))], indent=2))
        return 0
    for r in sorted(RULES, key=lambda r: (RANK[r.sev], r.id)):
        print(f"{r.id}  {r.sev:<8} {r.kind:<6} {r.title}  [checklist {r.ref}]")
    print(f"\n{len(RULES)} rules")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="secscan", description="Zero-dependency security scanner: secrets, insecure code, bad config, RSA inventory.",
                                epilog=f"Docs and AI audit prompt: {REPO_URL}")
    p.add_argument("--version", action="version", version=f"secscan {__version__}")
    sub = p.add_subparsers(dest="cmd")

    s = sub.add_parser("scan", help="scan a repository (default command)")
    s.add_argument("path", nargs="?", default=".")
    s.add_argument("-o", "--output", help="write report; format by extension (.md .json .sarif)")
    s.add_argument("-f", "--format", choices=["text", "md", "json", "sarif"], default="text")
    s.add_argument("--fail-on", choices=SEVERITIES[:4] + ["none"], default="high", help="exit 1 at or above this severity (default: high)")
    s.add_argument("--min-severity", choices=SEVERITIES[:4], default="low", help="hide findings below this severity")
    s.add_argument("--history", action="store_true", help="also scan the whole git history for secrets")
    s.add_argument("--history-commits", type=int, default=2000, help="max commits for --history (default 2000)")
    s.add_argument("--staged", action="store_true", help="scan only staged files (for pre-commit)")
    s.add_argument("--exclude", action="append", help="glob to skip (repeatable); also see .secscanignore")
    s.add_argument("--baseline", metavar="FILE", help="hide findings recorded in this baseline file; exit code uses new findings only")
    s.add_argument("--write-baseline", metavar="FILE", help="record all current findings in FILE (then report as if it were the baseline)")
    s.add_argument("--disable", action="append", default=[], metavar="IDS",
                   help="comma-separated rule ids to skip, e.g. COD-007,CFG-002 (repeatable)")
    s.add_argument("--no-rsa", dest="rsa", action="store_false", help="skip the RSA inventory")
    s.add_argument("-q", "--quiet", action="store_true", help="print nothing unless something fails")
    s.set_defaults(func=cmd_scan, rsa=True)

    h = sub.add_parser("hook", help="install a git pre-commit hook that blocks leaked secrets")
    h.add_argument("path", nargs="?", default=".")
    h.add_argument("--force", action="store_true")
    h.set_defaults(func=cmd_hook)

    c = sub.add_parser("ci", help="write a GitHub Actions workflow into the project")
    c.add_argument("path", nargs="?", default=".")
    c.add_argument("--force", action="store_true")
    c.set_defaults(func=cmd_ci)

    pr = sub.add_parser("prompt", help="copy the AI security-audit prompt into a project")
    pr.add_argument("path", nargs="?", default=".")
    pr.add_argument("--lang", choices=["de", "en"], default="de", help="report language the AI should use")
    pr.add_argument("--force", action="store_true")
    pr.set_defaults(func=cmd_prompt)

    sk = sub.add_parser("skill", help="install the security-audit and rsa-watch agent skills into a project")
    sk.add_argument("path", nargs="?", default=".")
    sk.add_argument("--agent", choices=["claude", "codex", "both"], default="claude")
    sk.add_argument("--force", action="store_true")
    sk.set_defaults(func=cmd_skill)

    r = sub.add_parser("rules", help="list all built-in rules")
    r.add_argument("--json", action="store_true", help="machine-readable output")
    r.set_defaults(func=cmd_rules)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except Exception:
            pass
    if os.name == "nt":
        os.system("")  # enable ANSI colors in the Windows console
    argv = list(sys.argv[1:] if argv is None else argv)
    commands = {"scan", "hook", "ci", "prompt", "skill", "rules", "-h", "--help", "--version"}
    if not argv or argv[0] not in commands:
        argv.insert(0, "scan")
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
