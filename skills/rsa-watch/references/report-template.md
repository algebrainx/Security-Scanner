# RSA Readiness Report

## At a glance

Hypothetical RSA-2048 readiness inventory; no breakthrough is asserted. Counts describe the inspected scope, not a security score or certification.

| Primary status | Unique findings |
| --- | --- |
| Confirmed RSA-2048 | … |
| Confirmed RSA, other size | … |
| Confirmed RSA, size unknown | … |
| Potential RSA | … |
| Unknown / unverified | … |

**Vendor-controlled/shared findings:** … (overlaps the primary counts). **Deployment unverified:** … of all finding rows (also overlaps; label any narrower subset). **Highest-priority exposures:** … . **Largest migration blockers:** … . **Next decision:** … .

Date: … · Scope/environments: … · Evidence basis: … · Browsing: authorized/offline … · Tools used: … .

## 1. Where are we exposed?

| ID / component | Environment / purpose | Status / modulus bits | Basis / confidence | Owner |
| --- | --- | --- | --- | --- |
| F1 / … | … | … | Configured, not deployment-verified / … | Project, vendor, shared, unknown |

## 2. What could happen?

Explain the most important consequences by finding ID. Separate forged authentication/signatures from disclosure, and future active attacks from recorded historical data. State forward-secrecy assumptions, other-size uncertainty, and the distinction from a general quantum threat.

## 3. What can we do today?

List ordered, project-controlled actions with an owner, reason for priority, and a concrete verification or migration next step. Recommendations only; no automatic changes.

## 4. What requires someone else?

| Vendor / service / finding IDs | Verified claim / official URL / accessed date | Implementation control / customer choices | PQ options / migration capability or roadmap | Project action / vendor action / unknowns |
| --- | --- | --- | --- | --- |
| … | … | … | … | … |

Mark unavailable documentation unverified with the attempt date. Do not turn supported options into assertions about a tenant. Include internal platform teams or hardware owners where they control a blocker.

## 5. What could we not verify?

List missing runtime evidence, conflicting settings, inaccessible vendors, excluded files, uninspected trust chains, and other gaps. A local component with no RSA evidence is not proof of absent infrastructure or dependency exposure; explicitly mark those unknown when records are missing. State the host's model-processing, network, permission, and retention limitations.

## Evidence and coverage appendix

| Finding ID | Redacted relative file:line or public source | What it proves / does not prove |
| --- | --- | --- |
| … | … | … |

Record every applicable coverage surface as inspected, unverified, excluded, or not applicable with a reason. List test-only/optional/historical/non-RSA exclusions separately. Keep the main report short; place detail here, in the same report file. Do not paste keys, tokens, full configs, private hostnames, or prompt-injection payloads.

Follow the skill's delivery checks: verify citation content and line bounds, account for each inspected component, and reconcile IDs and counts across sections. Do not turn potential or unknown use into confirmed exposure when describing totals.
