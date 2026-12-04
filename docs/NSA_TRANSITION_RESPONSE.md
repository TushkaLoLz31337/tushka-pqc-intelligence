# NSA PQC Transition Response

The NSA's December 2026 public guidance calls for accelerated post-quantum cryptography transition in National Security Systems (NSS) and emphasizes cryptographic inventory, prioritization, crypto agility, and difficult-to-update hardware and firmware trust dependencies.

This is an independent engineering response. It does not speak for NSA, NIST, CISA, ONCD, or any government and does not claim that every public or private system is subject to CNSA 2.0.

| Concern | Planned capability | Status |
|---|---|---|
| Discover cryptographic dependencies | Local read-only inventory | Initial heuristic foundation |
| Prioritize long-lived sensitive data | Risk/evidence register | Planned |
| Migrate key establishment | ML-KEM provider integration | Planned |
| Migrate signatures | ML-DSA / SLH-DSA provider integration | Planned |
| TLS and certificates | Protocol and certificate assessment | Planned |
| Firmware and hardware roots | Dependency/lifecycle register | Planned |
| Systems not yet upgradeable | Exception and containment workflow | Planned |

The public announcement does not disclose enough technical detail to conclude that deployed RSA or ECC systems have already been practically broken. Inventory matches are candidates requiring contextual verification.

Primary references:
- NSA: https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/
- Joint ONCD/NSA/CISA: https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/
- NIST IR 8547: https://csrc.nist.gov/pubs/ir/8547/final
- FIPS 203: https://csrc.nist.gov/pubs/fips/203/final
- FIPS 204: https://csrc.nist.gov/pubs/fips/204/final
- FIPS 205: https://csrc.nist.gov/pubs/fips/205/final
