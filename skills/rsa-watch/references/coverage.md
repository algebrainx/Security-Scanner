# Coverage and evidence guide

Use this checklist to record each surface as inspected, unverified, excluded, or not applicable **with a reason**. Not seeing a reference is not a reason to mark an entire external system not applicable. Scope takes precedence over coverage: do not open secrets or contact systems to fill gaps.

## Search seeds, not conclusions

Search reviewed files for relevant case and spelling variants. Follow identifiers and configuration selection rather than treating a match as a finding.

- `RSA`, `RSA2048`, `RSA_2048`, `RSA-2048`, `RSA_3072`, `RSA_4096`, `modulusLength`, `key_size`, `keySize`, `key_bits`, `rsa_keygen_bits`, `generateKeyPair`, `RSAPublicKey`, `RSA.Create`, `rsa.GenerateKey`, `KeyPairGenerator`.
- JOSE: `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `RSA1_5`, `RSA-OAEP`, `RSA-OAEP-256`, `kty: RSA`, `jwks`, `jws`, `jwe`, algorithm allowlists and fallback verification. `JWT`, `OAuth`, and `OIDC` alone do not identify algorithms. Never decode real tokens.
- Signatures/encryption: `RSASSA-PSS`, `RSASSA-PKCS1-v1_5`, `RSA_PKCS1`, `RSA/ECB/`, `SHA256withRSA`, `rsaEncryption`, XML `rsa-sha1`, `rsa-sha256`, `rsa-oaep-mgf1p`, `rsa-oaep`, `SignatureMethod`, `KeyTransportAlgorithm`, `1.2.840.113549.1.1.*`. Interpret an OID in context; a digest is not a key size.
- Transport/identity: `TLS_RSA_WITH_`, `ECDHE_RSA`, `DHE_RSA`, `rsa_pss_rsae`, `rsa_pss_pss`, `rsa_pkcs1`, `ssh-rsa`, `rsa-sha2-256`, `rsa-sha2-512`, host/user CA algorithms, `saml`, `x509`, `pkcs11`, `CKK_RSA`, `CKM_RSA`, `kms`, `hsm`, certificate issuance/key profiles and trust stores.
- Non-RSA comparators: `ES256`, `ECDSA`, `Ed25519`, `EdDSA`, `ECDH`, `X25519`, `AES`, `ChaCha20`, `HS256`, `HMAC`, `ML-KEM`, `ML-DSA`, `SLH-DSA`. These identify an operation, not the security of the surrounding system.

## Surfaces

| Surface | Trace in safe local evidence; document absent evidence |
| --- | --- |
| Application source | Selected sign/verify/encrypt/decrypt functions, key sources, feature flags, fallback paths, environment overrides, reachable entrypoints. Verification alone creates a trust dependency. |
| Direct/transitive dependencies | Manifests, lockfile dependency edges and already supplied SBOMs. Separate runtime, build, optional and development scopes. A crypto package's capabilities are not its caller's chosen algorithm. Missing lockfile coverage stays unknown; do not install or resolve packages. |
| JWT / OAuth / OIDC | Token issuer and verifier, accepted algorithms, public key provenance, client assertions, request objects, signed responses, JWE key management. Client secrets and opaque tokens say nothing about issuer signing keys. |
| SAML | IdP/SP assertion and response signatures, signing certificate roles, XML encryption/key transport; do not conflate signing with encryption. |
| TLS / certificate chains / mTLS | Client and server authentication, termination at proxy/CDN/LB/mesh, leaf and intermediate keys and signatures, trust anchors, issuance settings, actual versus allowed protocol/suite evidence. Issuer signature algorithm is not the subject key algorithm/size. An EC leaf can depend on an RSA issuer. |
| SSH | Server host keys, user public keys, CA trust, algorithm acceptance, and key exchange as separate roles. An `ssh-rsa` public key label alone does not prove SHA-1 signatures are negotiated. |
| VPN | IKE/IPsec/OpenVPN/WireGuard configurations; distinguish authentication, certificate chain, key exchange, and payload cipher. A product name is not algorithm evidence. |
| Cloud identity providers | Provider integration and configured issuer, signing/verifying roles, selected federation settings. Never fetch tenant JWKS or assume a documented default describes the tenant. |
| KMS / HSM | Referenced key type/size, allowed operations, wrapping versus signing, key custody and export policy; symmetric KMS encryption is not RSA merely because RSA keys are also offered. No account API calls. |
| Code / package / container signing | Signing and verification policies, release trust roots, public signing metadata, registries and CI provenance. Keyless signing may still depend on certificate issuers and identity-provider signatures. |
| Firmware / secure boot | Update verification roots, immutable ROM keys, boot chains, recovery and hardware replacement constraints; prioritize long-lived trust. |
| CI/CD / infrastructure as code | Runner authentication, deployment credentials by reference only, artifact trust, certificate resources and variable selection. Templates show intent, not applied state. Skip state and plan files. |
| Databases / backups | Transport identity, authentication, envelope key wrapping and restore paths; AES data encryption may still depend on RSA-wrapped data keys. Do not inspect dumps/backups. |
| Email | DKIM signing, S/MIME encryption/signatures, OpenPGP, mail-server TLS, externally managed domains. DNS TXT records and remote mail servers are not queried. |
| Payments | Gateway token/signature verification, mTLS, client assertions and HSM roles; never payment records or live gateway requests. |
| Blockchain | Transaction/validator signing versus RPC TLS, bridges, custodians and administration. Do not assume blockchain signing is RSA or label ECC post-quantum. |
| Third-party APIs / SaaS | SDK/config references, federation, API signing, webhook verification, transport and update trust. Discover relevant vendors from evidence, including indirect providers, without speculative vendor lists. |

## Evidence discipline

Use redacted relative file paths and line numbers; record a safe description rather than pasting full configuration. Distinguish configured intent, supplied public metadata, supplied operational evidence, public vendor capability, and inference. A certificate file is not evidence it is deployed. A key-size policy may set a minimum, not an exact size. If two artifacts disagree, preserve the conflict and request a non-secret confirmation of key metadata and environment selection from the owner.

In test directories, inspect safe text to distinguish test-only references; do not run tests. Exclude unused library capability from exposure counts when non-use is demonstrated. When use is unresolved, use Potential RSA. Clearly historical configuration remains historical unless another selected path still uses it.
