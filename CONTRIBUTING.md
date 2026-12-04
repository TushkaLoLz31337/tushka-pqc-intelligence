# Contributing

Thank you for helping improve Tushka PQC Intelligence.

## Ground rules

- Do not submit custom cryptographic primitives, protocols, key formats, or home-grown randomness.
- Prefer standards-track or finalized standards and maintained, independently reviewed providers.
- Never commit private keys, credentials, certificates containing private material, personal data, or customer inventories.
- Preserve attribution, copyright notices, licenses, and upstream provenance.
- Keep the default discovery workflow local and read-only.
- Include tests, threat considerations, and evidence for security-relevant claims.
- Label prototypes accurately; passing CI is not a security audit.

## Development

Requires Python 3.11+.

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -e ".[dev]"
ruff check .
ruff format --check .
pytest
```

## Pull requests

Describe the problem, scope, design, test evidence, security impact, compatibility implications, and documentation changes. Cryptographic changes require provider/version details, official test vectors, interoperability evidence, and an explicit downgrade/failure analysis.

Do not claim FIPS validation unless the exact cryptographic module and version have a valid applicable certificate.
