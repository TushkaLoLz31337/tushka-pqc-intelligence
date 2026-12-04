# Threat Model

## Assets

User data, private keys, certificates, cryptographic configuration, report integrity, release integrity, source provenance, and update trust.

## Threat actors and failure modes

- Local malware or a compromised host.
- Compromised dependencies, build infrastructure, release credentials, or update channels.
- Downgrade attacks, weak randomness, nonce reuse, or provider misconfiguration.
- Key loss, accidental disclosure, or unsafe backup.
- False positives and false negatives in inventory.
- Malicious or malformed source trees and configuration files.
- Operators mistaking candidate findings for proof of active use or exploitability.

## Security goals

- Read-only discovery by default.
- No secret collection or telemetry by default.
- Fail-closed provider selection; no silent downgrade.
- Explicit provider identity and version.
- Evidence-backed findings with confidence and limitations.
- Signed release artifacts and independently verifiable provenance.
- Safe handling of untrusted source trees.

## Out of scope

Guaranteeing complete cryptographic discovery, securing a compromised host, automatically upgrading remote services or firmware, replacing enterprise PKI/HSM/key management, or claiming module certification.

## Required production reviews

Provider security, side-channel posture, memory handling, entropy, key lifecycle, serialization, downgrade resistance, interoperability, platform hardening, supply-chain security, and independent cryptographic review.
