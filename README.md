# Tushka PQC Intelligence

**Independent, local-first post-quantum cryptography security suite.**

Tushka PQC is being built as a downloadable toolset for cryptographic discovery, migration planning, standards tracking, and post-quantum operations through reviewed cryptographic providers.

## Project status

**Development foundation — not production security software.**

The initial package provides a local CLI and read-only heuristic inventory scanner. It does not yet implement encryption, key generation, signatures, TLS termination, certificate issuance, or production key management. Do not use it as a security boundary.

## Git repository integrity

This repository is intended to use GitHub's SHA-256 object format. SHA-256 Git repositories are currently a GitHub public-preview feature. Object IDs are 64 hexadecimal characters; tools must not assume 40-character IDs. Git 2.30+ is required, and Git 2.41+ is required to clone an empty SHA-256 repository. The object format cannot be changed after repository creation. See [GitHub's documentation](https://docs.github.com/en/repositories/creating-and-managing-repositories/about-repositories#about-sha-256-repositories).

SHA-256 Git object IDs are separate from cryptographic algorithms used by the application. They do not, by themselves, make the application post-quantum secure.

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

## Quick start

Requires Python 3.11 or newer.

```bash
python -m venv .venv
. .venv/bin/activate          # Windows: .venv\Scripts\activate
python -m pip install -e ".[dev]"
tushka-pqc --help
pytest
```

Example inventory:

```bash
tushka-pqc scan ./path/to/project --format json --output pqc-inventory.json
```

The scanner reads files and emits candidate findings. It does not prove that an algorithm is active, insecure in a particular deployment, or exploitable.

## Roadmap

See [ROADMAP.md](ROADMAP.md), [THREAT_MODEL.md](docs/THREAT_MODEL.md), and [NSA_TRANSITION_RESPONSE.md](docs/NSA_TRANSITION_RESPONSE.md).

## Security

Please do not report vulnerabilities in public issues. See [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
