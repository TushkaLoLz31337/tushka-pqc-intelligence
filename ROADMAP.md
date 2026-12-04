# Roadmap

This roadmap is directional, not a promise of delivery dates. Security gates take precedence over feature velocity.

## 0.1 — Foundation (current)

- [x] Independent repository and project scope
- [x] CLI-first Python foundation
- [x] Read-only heuristic source scanner
- [x] Threat model and security policy
- [x] Initial tests and CI workflow
- [x] SHA-256-aware CI proven green
- [x] Canonical license and release metadata review
- [x] JSON schemas and documentation consistency review

## 0.2 — Inventory quality

- [ ] Dependency and package-lock inventory
- [ ] Certificate and public-key metadata inspection (no private-key extraction)
- [ ] TLS/SSH configuration inspection with explicit target consent
- [ ] Evidence provenance, confidence rationale, and deduplication
- [ ] SARIF and CycloneDX/SPDX export evaluation
- [ ] False-positive/false-negative benchmark corpus

## 0.3 — Migration planning

- [ ] Standards and policy profiles with dated source references
- [ ] Risk scoring that exposes assumptions instead of hiding them
- [ ] Crypto-agility and system-owner register
- [ ] Exception, compensating-control, and upgradeability workflow
- [ ] Offline policy bundles and signed update metadata

## 0.4 — Provider-backed PQC operations (security-gated)

- [x] Provider evaluation documented; OpenSSL native provider selected as primary integration target
- [ ] Provider capability probe and supported-version detection
- [ ] ML-KEM implementation through a maintained provider
- [x] ML-DSA-87 operational smoke test through OpenSSL 3.5+ (ephemeral signing + valid/modified signature verification)\n- [ ] SLH-DSA implementation through a maintained provider
- [ ] Official test vectors and cross-implementation interoperability
- [ ] Hybrid key establishment design review
- [ ] Key lifecycle, storage, zeroization, entropy, and downgrade review
- [ ] Independent cryptographic security review before public release

## 0.5 — Local application

- [ ] Versioned encrypted container format based on reviewed standards
- [ ] Safe file/folder workflows with atomic writes and recovery
- [ ] OS-backed key storage adapters
- [ ] SDK and stable machine-readable interfaces
- [ ] Desktop UI only after core interfaces stabilize

## 0.8 — Release qualification

- [ ] Reproducible build process
- [ ] Signed release artifacts and verified checksums
- [ ] SBOM and provenance attestations
- [ ] Vulnerability disclosure and response process
- [ ] Independent penetration and cryptographic review
- [ ] Supported-platform test matrix

## 1.0 — Production consideration

Only after all security gates are independently satisfied. No release number alone implies certification, FIPS validation, or suitability for classified/NSS use.
