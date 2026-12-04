# Security Policy

## Current status

This project is under active development and is **not production security software**. The initial inventory scanner is heuristic and read-only. It does not implement cryptographic primitives or establish a security boundary.

## Reporting a vulnerability

Do not publish exploit details in a public issue. Use GitHub private vulnerability reporting when enabled. If unavailable, contact maintainers through a verified security contact published in the repository profile. Do not include secrets or personal data.

## Cryptographic requirements

- No custom cryptographic primitives or protocols.
- No silent downgrade from PQC/hybrid to classical-only operation.
- No hard-coded keys or credentials.
- No logging of secret key material.
- Provider identity/version must be visible.
- Provider updates require review, test vectors, interoperability tests, and change records.
- Formal validation claims require a matching certificate and validated module boundary.
