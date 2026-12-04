# Architecture

## Product boundary

The product is an independently downloadable, local-first tool. It must not require Tushka-hosted services, hosted APIs, a subscription, or a user account to perform core local tasks.

## Layers

1. **CLI and local interface** — explicit commands, predictable exit codes, machine-readable output.
2. **Inventory engine** — read-only source, dependency, certificate metadata, and configuration inspection.
3. **Evidence model** — source path, line/range, file digest, detection method, timestamp, confidence, and review state.
4. **Policy and migration engine** — dated standards profiles, applicability scope, risk rationale, and migration tasks.
5. **Cryptographic provider boundary** — narrow adapter to maintained libraries; provider and version visible in every operation.
6. **Local key and data lifecycle** — OS keystores, hardware-backed options where available, authenticated formats, backups, and recovery.
7. **Distribution and update trust** — signed artifacts, checksums, SBOM, provenance, and reproducible builds.

## Provider direction

The primary integration target is OpenSSL 3.5+ native provider/EVP APIs for finalized NIST PQC algorithms. The optional FIPS deployment profile must use the exact validated module and configuration documented for NIST CMVP certificate #5586; this does not validate the Tushka application. wolfProvider remains a secondary candidate for later comparison. oqs-provider/liboqs is reserved for isolated experimental or interoperability work, not as a silent replacement for native standardized implementations.

See [PROVIDER_EVALUATION.md](PROVIDER_EVALUATION.md) for the dated decision record, candidate limitations, sources, and qualification gates.

No custom cryptography. No automatic downgrade. If a requested operation is unavailable, fail closed and explain why.

## File encryption design gate

Do not invent a proprietary encryption container. Before implementation, specify and review authenticated encryption, KEM encapsulation, key derivation, nonce handling, chunking/streaming, metadata authentication, versioning, corruption detection, atomic writes, rollback protection, and recovery semantics. The format must be interoperable or fully specified and independently reviewed before it is called stable.

## Platform security

Use platform-native key stores where possible. Hardware-backed storage availability and assurance differ by operating system and device. Never silently export or persist plaintext private keys.

## SHA-256 Git object format

The repository uses Git's SHA-256 object format. This is independent of cryptographic operations performed by the application. All tooling must avoid assumptions that object IDs are exactly 40 characters. CI initializes a SHA-256 Git repository explicitly because generic checkout actions may initialize SHA-1 repositories.
