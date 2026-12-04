# Tushka PQC Intelligence

**Independent, local-first post-quantum cryptography security suite.**

Tushka PQC is being built as a downloadable toolset for cryptographic discovery, migration planning, standards tracking, and post-quantum operations through reviewed cryptographic providers.

## Project status

**Development foundation — not production security software.**

The current package provides a local CLI, a read-only heuristic inventory scanner, an OpenSSL provider capability listing, and ephemeral ML-KEM and ML-DSA operational self-tests. The ML-KEM test exercises key generation, encapsulation, decapsulation, and modified-ciphertext handling; the ML-DSA test exercises key generation, signing, valid verification, and modified-signature rejection. Both use temporary files. The package does not yet provide user key management, file encryption, reusable signing workflows, TLS termination, certificate issuance, or production key management. Do not use it as a security boundary.

## Git SHA-256 repository compatibility

This repository was created with GitHub's SHA-256 Git object format. This is distinct from the cryptographic algorithms implemented by the application: it protects Git object identity/integrity and does not itself make application encryption post-quantum secure.

GitHub announced SHA-256 repository support as a public preview on December 3, 2026. The format is fixed at repository creation and cannot be converted in place. SHA-256 Git object IDs are 64 hexadecimal characters; tooling must not assume the 40-character SHA-1 length. Use Git 2.30+ generally and Git 2.41+ to clone an empty SHA-256 repository. GitHub's docs warn that push/fetch between SHA-1 and SHA-256 repositories is not supported.

Before using a Git client, SDK, webhook consumer, or CI action, verify SHA-256 object-format support. Check a local clone with `git rev-parse --show-object-format`; use GitHub's repository hash-algorithm REST endpoint to confirm the remote. Do not infer the algorithm solely from an object ID's length.

References:
- https://blog.github.com/changelog/2026-12-03-sha-256-git-repositories-are-now-in-public-preview/
- https://docs.github.com/en/repositories/creating-and-managing-repositories/about-repositories#about-sha-256-repositories
- https://docs.github.com/en/rest/repos/repos#get-the-hash-algorithm-for-a-repository

## Design commitments

1. Never invent cryptographic algorithms or protocols.
2. Use standardized algorithms and maintained implementations; pin and review providers.
3. Fail closed when a requested cryptographic capability is unavailable.
4. Keep local operation independent of Tushka-hosted infrastructure.
5. Make inventory read-only by default. Never silently rewrite source code, certificates, keys, or system configuration.
6. Distinguish standards compliance, provider conformance, and formal module validation.
7. Preserve source attribution, licenses, evidence, confidence, and review history.
8. Do not claim complete discovery: heuristic scans can miss dynamic, generated, native, hardware, and remotely configured cryptography.

## Standards baseline

- NIST FIPS 203 — ML-KEM
- NIST FIPS 204 — ML-DSA
- NIST FIPS 205 — SLH-DSA
- NIST IR 8547 — transition guidance

## Cryptographic provider decision

OpenSSL 3.5+ native provider/EVP APIs are the primary integration target. The optional FIPS deployment profile is separately gated and must follow the exact NIST CMVP certificate and security policy; it does not make this application FIPS validated. See [the provider evaluation](docs/PROVIDER_EVALUATION.md).

## Quick start

Requires Python 3.11 or newer.

```bash
python -m venv .venv
. .venv/bin/activate          # Windows: .venv\\Scripts\\activate
python -m pip install -e ".[dev]"
tushka-pqc --help
pytest
```

Example source inventory:

```bash
tushka-pqc scan ./path/to/project --format json --output pqc-inventory.json
```

Example local OpenSSL provider inventory:

```bash
tushka-pqc provider probe
tushka-pqc provider probe --provider fips --format json\ntushka-pqc provider mlkem-self-test --parameter-set ML-KEM-1024 --format json\ntushka-pqc provider mldsa-self-test --parameter-set ML-DSA-87 --format json
```

The provider probe lists locally advertised algorithms only. The ML-KEM self-test defaults to ML-KEM-1024 to align its baseline with the CNSA 2.0 NSS profile; ML-KEM-512 and ML-KEM-768 remain selectable for other profiles. It performs a real ephemeral round trip using OpenSSL 3.5+ and checks that a modified ciphertext does not reproduce the original shared secret. The ML-DSA self-test defaults to ML-DSA-87, creates an ephemeral signing key, verifies a generated signature, and confirms a modified signature is rejected. It emits no key material or shared secrets. This smoke test is not a complete FIPS 203 validation, does not establish FIPS 140 validation or approved-mode operation, and does not qualify the application for production security use. The same limitations apply to the ML-DSA smoke test: it is not a complete FIPS 204 conformance test or an application security qualification.

The scanner reads files and emits candidate findings. It does not prove that an algorithm is active, insecure in a particular deployment, or exploitable.

## Roadmap

See [ROADMAP.md](ROADMAP.md), [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md), and [docs/NSA_TRANSITION_RESPONSE.md](docs/NSA_TRANSITION_RESPONSE.md).

## Security

Please do not report vulnerabilities in public issues. See [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
