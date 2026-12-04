# Interpret impact without overstating it

The baseline scenario assumes practical compromise of the relevant RSA-2048 keys/operations, such as by factoring their moduli. A padding bug or a compromised individual key is a different, narrower scenario. No timeline, actual breakthrough, or extension to all RSA sizes is asserted.

| Role | Conditional consequence and distinction |
| --- | --- |
| Signatures and authentication | A usable signing key compromise can permit forged tokens, assertions, certificates, artifacts or updates within the verifier's trust policy. Verification-only services are exposed too. Authentication is a use of signatures; signatures do not encrypt the signed data. Existing signatures do not automatically prove when a document was signed; independently protected timestamps and archival validation matter. |
| RSA encryption / wrapping / transport | Recovered RSA private operations can expose ciphertexts or wrapped symmetric keys, including retained historical material. Rotating a key now cannot retroactively protect copies already captured under the old key. Re-encryption or rewrapping plans need data-lifetime and retention analysis. |
| TLS 1.2 | Static `TLS_RSA_WITH_*` transport can expose recorded sessions after RSA key recovery. `ECDHE_RSA`/`DHE_RSA` uses RSA for authentication and ephemeral (EC)DH for key agreement; RSA-only compromise does not by itself decrypt properly implemented past sessions with erased ephemeral secrets. Future active impersonation remains a concern. |
| TLS 1.3 | RSA key transport is absent, but RSA authentication can remain. Cipher-suite names do not establish certificate algorithms, chain keys, or the negotiated key-exchange group. Do not claim every TLS 1.3 connection has forward secrecy: PSK-only and 0-RTT need separate treatment. |
| Certificate chains | Examine subject keys and issuer signatures separately along relevant trust paths. A root's self-signature is not the basis of its configured trust; its key's role in issuing trusted certificates matters. An EC leaf does not eliminate an RSA intermediate dependency. |
| Hardware / vendors | Non-exportable keys and HSM custody do not remove mathematical RSA exposure. Replacement can require firmware, trust-store, protocol, contractual, or device changes outside the developer's control. |

RS256/384/512 and PS256/384/512 encode signature/hash choices, not modulus sizes. RSA-PSS instead of PKCS#1 v1.5, SHA-512 instead of SHA-256, or OAEP instead of another padding scheme still uses RSA. RSA-4096 is a separate inventory item, not a proven remedy for an unspecified mathematical breakthrough. `rsa-sha2-256`/`rsa-sha2-512` in SSH remains RSA even when SHA-1 signatures are disabled.

An RSA-specific failure does not itself break ECDSA, Ed25519, ECDH, AES, or HMAC. A cryptographically relevant quantum attack is broader: Shor-type attacks threaten RSA and traditional discrete-log systems including ECC and finite-field DH. Classical forward secrecy alone does not solve that broader recorded-traffic threat. Do not equate symmetric cryptography's quantum considerations with RSA factoring.

## Recommendations, not automatic changes

- Begin with evidence gaps, owners, key and trust inventories, algorithm agility, replacement procedures, and data retention. Prioritize hard-to-update firmware roots and long-lived encrypted material with plausible RSA dependencies.
- Where supported end to end, ECC can reduce an RSA-specific dependency; it is not a post-quantum migration. Check issuer chains, peers, identity providers, protocols, clients, hardware, and verification policies before recommending a specific alternative.
- ML-KEM (FIPS 203) establishes shared secrets; it is neither a signature algorithm nor a drop-in bulk encryption function. ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) are signature standards. Standardization does not establish availability in a particular TLS stack, JWT implementation, HSM, vendor, or compliance regime. Check current official integration documentation and errata. Use supported protocol profiles and vetted libraries; do not design custom hybrid schemes.
- Propose staged interoperability/performance tests, key rotation, certificate reissuance, verifier updates, and a recovery plan. Plan safe transition and rollback without restoring an algorithm already declared compromised. Never silently widen accepted JWT algorithms, use `none`, or substitute shared-secret HMAC for asymmetric trust without redesign and review.
- Separate what the project can change today, what needs partners/vendors, and what remains unknown. Do not invent migration dates, compliance guarantees, or an emergency where none is established.

## Official references

Reference baseline checked 2026-11-29; consult current official sources when making version-specific recommendations. These links are documentation, not permission to browse.

- [RFC 7518: JOSE algorithms](https://www.rfc-editor.org/rfc/rfc7518), sections 3, 4 and 6.
- [RFC 8017: RSA schemes](https://www.rfc-editor.org/rfc/rfc8017.txt), sections 7–9.
- [RFC 5246: TLS 1.2](https://www.rfc-editor.org/rfc/rfc5246.txt), section 7.4.7.
- [RFC 8446: TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446), sections 1.2, 2 and appendix E.
- [RFC 5280: certificate fields and paths](https://www.rfc-editor.org/rfc/rfc5280.txt), sections 4 and 6.
- [RFC 8332: SSH RSA with SHA-2](https://www.rfc-editor.org/rfc/rfc8332.txt), section 3.
- [RFC 8725: JWT best practices](https://www.rfc-editor.org/rfc/rfc8725.txt), section 3.
- [NIST PQC overview](https://www.nist.gov/cybersecurity-and-privacy/what-post-quantum-cryptography).
- [FIPS 203: ML-KEM](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204: ML-DSA](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 205: SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final).
