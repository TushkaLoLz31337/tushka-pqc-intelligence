# Cryptographic Provider Evaluation

**Decision record:** ADR-0001  
**Reviewed:** 2026-12-04  
**Status:** OpenSSL selected as the primary integration target; first ML-KEM operation smoke test implemented; full implementation and qualification remain pending.

## Executive decision

Use the OpenSSL 3.5+ provider/EVP architecture as the primary cryptographic integration target. Prefer OpenSSL's native implementations of the finalized NIST algorithms over implementing cryptography ourselves or making the experimental `liboqs` / `oqs-provider` stack the default.

Keep the provider boundary replaceable. wolfProvider is a secondary candidate for a later comparative interoperability and packaging test. Do not ship multiple providers merely to increase algorithm count.

This is an engineering selection for the next prototype phase. It is **not** a declaration that Tushka PQC is production-ready, FIPS validated, suitable for classified systems, or approved for any regulated deployment.

## Requirements and scoring criteria

Provider selection must account for all of the following:

1. Finalized standards and exact parameter sets: FIPS 203 ML-KEM-512/768/1024; FIPS 204 ML-DSA-44/65/87; FIPS 205 SLH-DSA parameter sets.
2. Supported operations and encodings, not merely an algorithm name appearing in a feature list.
3. Active maintenance, release cadence, security advisories, and supported upstream versions.
4. Documented API and stable provider/EVP integration surface.
5. Licensing and redistribution obligations for source, binaries, dependencies, and installers.
6. Target operating systems, CPU architectures, offline packaging, and update burden.
7. Side-channel posture, test vectors, interoperability, and independent review.
8. Exact FIPS 140-3 certificate scope and tested operational environments where a validated profile is required.
9. Key serialization, import/export formats, error behavior, and safe key lifecycle support.
10. Reproducible build and software supply-chain evidence.

No single feature matrix substitutes for an implementation review.

## Candidate assessment

### OpenSSL native provider — primary candidate

OpenSSL 3.5 documentation lists native ML-KEM support for all three parameter sets in both the default and FIPS providers, with key generation and encapsulation/decapsulation APIs. Its documentation also lists ML-DSA and SLH-DSA key types and signature APIs. This makes its provider/EVP interface a suitable common integration boundary.

OpenSSL 3.5.10 was listed as a security patch release dated 2026-12-01. The project must track the current supported patch release and security advisories; do not freeze the general-purpose runtime at an old patch merely because a FIPS module version is fixed.

**Decision:** Primary target for the first native adapter prototype. The repository now contains an ephemeral ML-KEM-1024 operational smoke test using the explicitly selected OpenSSL default provider. ML-KEM-1024 is the CNSA 2.0 parameter set for NSS key establishment; other deployments must select the parameter set required by their applicable profile. It performs key generation, encapsulation, decapsulation, shared-secret equality comparison, and a modified-ciphertext check. It is not a complete FIPS 203 conformance test or a provider validation.

### OpenSSL FIPS Provider 3.5.9 — optional compliance profile candidate

NIST CMVP lists certificate **#5586** for the OpenSSL FIPS Provider, FIPS 140-3, Active, overall Level 1, with a sunset date of 2031-11-12. The associated security policy identifies the validated module as version **3.5.9** and lists tested module files for Linux/FreeBSD, Windows, and macOS. OpenSSL's published validation announcement states that the approved algorithm set includes ML-KEM key establishment, ML-DSA signatures, and SLH-DSA signatures.

Important constraints:

- The validation applies to the named cryptographic module and the configurations/operational environments in its NIST security policy, not automatically to this application or every OpenSSL build.
- The certificate caveat requires operation in approved mode. The security policy and installation/initialization instructions must be followed.
- The validated module version is 3.5.9. A later general OpenSSL patch release does not silently change the module's validation identity; compatibility and security maintenance must be checked against the vendor policy and current advisories.
- FIPS status is an explicit deployment profile, not an inferred property. The application must verify the selected provider, approved operation indicators, configuration, and failure state. No "FIPS mode" badge may be shown merely because OpenSSL is installed.

**Decision:** Preserve an optional FIPS profile in the architecture. Do not claim Tushka PQC itself is FIPS validated. Before offering this profile, test exact supported module builds, platform configurations, security policy requirements, and approved-service indicators.

### liboqs / oqs-provider — research and interoperability candidate

The Open Quantum Safe project's own provider documentation says that OpenSSL 3.5+ has native implementations of an increasing set of standardized PQ algorithms and disables its corresponding standardized algorithms when the native OpenSSL implementation exists. The project describes oqs-provider as primarily a vehicle for experimental PQ cryptography and explicitly discourages using its standardized implementations in place of OpenSSL's native ones because of implementation and key-representation disparities.

The oqs-provider release history also records memory-safety fixes and other security corrections. That is normal evidence to track for any dependency, not a reason to dismiss the project.

**Decision:** Do not make oqs-provider the default production provider. Use it only in isolated research/interoperability tests where an experimental or non-standard algorithm is explicitly needed. Never silently substitute its algorithm for a standardized OpenSSL implementation.

### wolfProvider — secondary candidate

wolfProvider documents ML-KEM, ML-DSA, and SLH-DSA support through the OpenSSL 3 EVP interface, with requirements including wolfSSL 5.9.2+ and OpenSSL 3.6+. Its documentation describes the supported parameter sets and operation coverage, and notes that the packaged Debian build does not currently expose PQC because its system OpenSSL is older than 3.6.

**Decision:** Keep as a secondary candidate for a controlled compatibility and distribution test. Before adoption, independently review its license and redistribution terms, exact release support, FIPS validation scope, platform packages, and interoperability behavior.

## Selected integration architecture

- Keep the existing Python CLI and read-only inventory engine.
- Add a narrow native-provider adapter boundary. The current adapter invokes OpenSSL's documented command-line interface; do not expose raw provider internals throughout the Python application.
- Detect provider version, loaded providers, available algorithm names, supported parameter sets, and required operations at runtime.
- Emit a machine-readable capability report including provider identity and version. Do not report an algorithm as usable until an actual operation self-test succeeds.
- Keep algorithm selection explicit. Unsupported requested operations fail closed with a clear error.
- Never silently downgrade from PQC to classical-only cryptography, substitute an experimental algorithm, or mix key formats without an explicit versioned interoperability rule.
- Use official NIST ACVP/CAVP vectors and published test vectors where applicable, then cross-test with an independent implementation.
- Keep cryptographic operations offline by default. No key material, plaintext, or file contents may be sent to a network service.
- Do not implement file/folder encryption until the KEM + KDF + AEAD container format, metadata authentication, chunking, nonce rules, atomic writes, recovery, and downgrade behavior have a separate review.

## Immediate implementation gates

1. [x] Build a provider capability probe for OpenSSL and capture its version/provider details.
2. [x] Test ML-KEM-1024 key generation, encapsulation, and decapsulation locally; verify both parties derive the same secret and modified ciphertexts do not reproduce it. The repository includes mocked unit tests and an optional real-provider integration test that runs when OpenSSL 3.5+ is installed.
3. [x] Add ML-DSA-87 sign/verify and negative verification tests through the explicitly selected OpenSSL default provider; other parameter sets remain selectable.
4. [ ] Add SLH-DSA sign/verify tests, including realistic performance and signature-size measurements.
5. [ ] Compare output interoperability with a second maintained implementation.
6. [ ] Verify provider license, build provenance, platform support, and binary packaging before bundling.
7. [ ] Add fuzzing, sanitizers where available, dependency scanning, and independent cryptographic review before any security-use claim.

## Sources reviewed

- OpenSSL 3.5 documentation overview: https://docs.openssl.org/3.5/man7/
- OpenSSL ML-KEM key management: https://docs.openssl.org/3.5/man7/EVP_PKEY-ML-KEM/
- OpenSSL ML-KEM encapsulation: https://docs.openssl.org/3.5/man7/EVP_KEM-ML-KEM/\n- NSA CNSA Suite 2.0 and Quantum Computing FAQ: https://www.nsa.gov/Portals/75/documents/CNSA%20Suite%20documents%2009-2026/CSI_CNSA_2.0_FAQ_.pdf
- OpenSSL pkeyutl KEM operations: https://docs.openssl.org/3.5/man1/openssl-pkeyutl/
- OpenSSL ML-DSA: https://docs.openssl.org/3.5/man7/EVP_PKEY-ML-DSA/
- OpenSSL 3.5 release notes: https://openssl-library.org/news/openssl-3.5-notes/
- NIST CMVP certificate #5586: https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5586
- NIST security policy for certificate #5586: https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5586.pdf
- OpenSSL FIPS validation announcement: https://www.openssl-corporation.org/blog/fips-provider-3-5-9-validated-post-quantum-included.html
- oqs-provider project and limitations: https://github.com/open-quantum-safe/oqs-provider
- wolfProvider PQC documentation: https://www.wolfssl.com/documentation/manuals/wolfprovider/chapter11.html

## Re-evaluation triggers

Revisit this decision if OpenSSL changes support or maintenance status, a material security advisory affects the selected implementation, required target platforms are unsupported, interoperability fails, licensing prevents redistribution, or another provider demonstrates a materially stronger reviewed security and maintenance posture.
