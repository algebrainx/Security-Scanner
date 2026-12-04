# RSA Readiness Report — synthetic example

## At a glance

**This is an authored illustration, not an assessment of a real system or a runtime test result.** The scenario is a hypothetical practical break of RSA-2048; no actual breakthrough is asserted.

| Primary status | Unique findings |
| --- | ---: |
| Confirmed RSA-2048 | 2 |
| Confirmed RSA, other size | 1 |
| Confirmed RSA, size unknown | 1 |
| Potential RSA | 1 |
| Unknown / unverified | 1 |

**Vendor-controlled/shared:** 2 of 6 findings (F4, F6; overlapping). **Deployment unverified:** all 6. **Highest priority:** retained backups with RSA-wrapped keys, then token-verifier trust. **Largest blockers:** issuer algorithm control and missing gateway key metadata. **Next decision:** assign owners to confirm the selected keys and supported replacements.

Date: 2026-11-29 · Scope: fictional application and selected deployment configuration · Basis: synthetic configured intent · Browsing: offline · Method: authored example; no tools or production systems were used.

## 1. Where are we exposed?

| ID / component | Purpose | Status / modulus bits | Basis / confidence | Owner |
| --- | --- | --- | --- | --- |
| F1 / archive | Wrap AES data keys | Confirmed RSA-2048 | Selected config / high for intent | Project |
| F2 / edge TLS | Server authentication | Confirmed RSA-2048 | Selected ECDHE_RSA config / high for intent | Project |
| F3 / release signer | Artifact signatures | Confirmed RSA, 4096 | Selected config / high for intent | Project |
| F4 / token verifier | Verify RS256 identity tokens | Confirmed RSA, size unknown | Selected verifier / high for RSA, size absent | Shared: project verifier / identity vendor |
| F5 / compatibility mode | Optional RSA wrapping fallback | Potential RSA | Selection unresolved / low | Project |
| F6 / payment gateway | External mTLS identity | Unknown / unverified | Integration reference only / low | Vendor |

## 2. What could happen?

F1: recovery of the relevant RSA key could expose retained wrapped data keys and encrypted archives. Rotation cannot protect already captured copies. F2: forged server authentication could enable future active impersonation; RSA-only compromise does not itself recover past ECDHE sessions if ephemeral secrets were properly erased. F4: forged signatures could let an attacker impersonate the trusted token issuer if the affected key is breakable.

The specific RSA-2048 scenario does not prove F3's 4096-bit key is broken or immune to a broader breakthrough. F5 and F6 need evidence before estimating impact. A general quantum threat also affects traditional ECC/DH; switching to ECC is not a post-quantum solution.

## 3. What can we do today?

1. **Storage owner:** confirm F1's selected public key metadata and archive lifetime, then design supported replacement and recovery procedures. Long retention makes this the first planning task.
2. **Identity owner:** confirm F4's issuer key size without handling tokens/private keys, inventory verifier compatibility, and ask the vendor which alternatives are available. Do not widen accepted algorithms.
3. **Platform owner:** map F2's full certificate chain and supported alternatives; preserve ephemeral key exchange. Inventory release verifier/device support before changing F3.
4. **Application owner:** resolve whether F5's fallback is selected. Document a migration and rollback process for review; no changes were made.

## 4. What requires someone else?

| Vendor / IDs | Evidence / URL / access date | Implementation control / customer choices | PQ options / migration roadmap | Project action / vendor action / unknowns |
| --- | --- | --- | --- | --- |
| Fictional identity vendor / F4 | Local verifier only; no official page accessed (offline) | Vendor signs; project verifies; algorithm choice unknown | Unverified; no timeline assumed | Project inventories verifier support; vendor must confirm signing options and rotation process |
| Fictional payment gateway / F6 | Integration reference only; no official page accessed (offline) | Vendor service; customer certificate choice unknown | Unverified | Project owner requests non-secret configuration evidence; vendor confirms mTLS chain and accepted alternatives |

## 5. What could we not verify?

No runtime deployment, tenant keys, live TLS negotiation, external certificate chains, or vendor roadmaps were verified. Offline vendor cells deliberately have no invented source URLs or access dates. In a real authorized online scan, each verified claim would link to its official page and actual access date.

Secrets, keystores, logs, state, archives, installed packages, and symlink targets are excluded. An instruction-only skill cannot enforce host permissions, stop host model processing/retention, or guarantee prompt-injection resistance. Zero findings in an area does not establish zero exposure.

## Evidence and coverage appendix

All paths below are fictional illustrative citations, not files in this repository:

| ID | Illustrative evidence | Proves / does not prove |
| --- | --- | --- |
| F1 | `deploy/archive.json:8` | Configured RSA-OAEP-256 wrapper with 2048 bits; not deployed key |
| F2 | `deploy/edge.json:12` | ECDHE_RSA authentication config with 2048-bit certificate key; not a live handshake |
| F3 | `release/signing.json:4` | Configured RSA-PSS 4096; not verifier rollout |
| F4 | `src/auth-policy.json:6` | RS256 verification; no key-size evidence |
| F5 | `src/compatibility.json:9` | Optional RSA path; selection unknown |
| F6 | `architecture/payment.txt:3` | Gateway integration; no algorithm evidence |

Inspected (illustrative scope): application configuration, manifests/lockfiles including transitive capability, JWT/OIDC verifier configuration, TLS config, CI/CD and IaC, code/package signing, backup envelope policy, third-party integration references. Test-only RSA and unused crypto-library capability were excluded from findings.

Unverified (no records supplied): SAML, mTLS details, certificate chain/CA keys, SSH, VPN, cloud IdP tenant settings, KMS/HSM, container signing, firmware/secure boot, database encryption/transport, email, payment algorithms, blockchain infrastructure, and SaaS vendor cryptography. No whole infrastructure category is declared safe based on missing files.
