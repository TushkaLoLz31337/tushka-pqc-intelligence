# Threat Model

## Assets
User data, private keys, certificates, cryptographic configuration, report integrity, release integrity, source provenance.

## Threats
Local malware; compromised dependencies or build infrastructure; malicious updates; downgrade or weak-randomness errors; key loss; false positives and false negatives; incomplete source scanning; operators mistaking candidate findings for proof.

## Security goals
Read-only discovery; no secret collection or telemetry by default; fail-closed provider selection; explicit provider metadata; signed release artifacts; evidence-backed findings; safe handling of untrusted source trees.

## Out of scope
Guaranteeing complete cryptographic discovery, securing a compromised host, automatically upgrading remote services or firmware, replacing PKI/HSM/enterprise key management, or claiming module certification.

## Required production reviews
Provider security, side-channel posture, memory handling, entropy, key lifecycle, serialization, downgrade resistance, interoperability, platform hardening, supply-chain security, and independent cryptographic review.
