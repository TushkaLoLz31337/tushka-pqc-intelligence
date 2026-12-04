# NSA PQC Transition Response

The NSA's December 2026 public guidance calls for accelerated post-quantum cryptography transition in National Security Systems (NSS) and emphasizes cryptographic inventory, prioritization, crypto agility, and difficult-to-update hardware and firmware trust dependencies.

This is an independent engineering response. It does not speak for NSA, NIST, CISA, ONCD, or any government and does not claim that every public or private system is subject to CNSA 2.0. The joint ONCD/NSA/CISA statement assesses that the newly disclosed advances do not currently present an immediate and widespread threat; the public statements do not identify the affected cryptographic systems or disclose technical details sufficient to conclude that deployed RSA or ECC have been practically broken.

| Concern | Planned capability | Status |
|---|---|---|
| Discover cryptographic dependencies | Local read-only inventory | Initial heuristic foundation |
| Prioritize long-lived sensitive data | Risk/evidence register | Planned |
| Migrate key establishment | ML-KEM provider integration | Planned |
| Migrate signatures | ML-DSA / SLH-DSA provider integration | Planned |
| TLS and certificates | Protocol and certificate assessment | Planned |
| Firmware and hardware roots | Dependency/lifecycle register | Planned |
| Systems not yet upgradeable | Exception and containment workflow | Planned |

The public announcement does not disclose enough technical detail to conclude that deployed RSA or ECC systems have already been practically broken. Inventory matches are candidates requiring contextual verification. The NSA's accompanying immediate-actions guidance emphasizes cryptographic inventory across TLS, IPsec, SSH, PKI/certificates, code signing, Wi-Fi, and identity credentials; it also calls out firmware signatures and hardware roots of trust because these may be difficult to update after acquisition. Systems that cannot be upgraded need explicit risk ownership, compensating controls, and a tracked modernization path.

## Engineering response sequence

1. **Inventory first:** expand beyond source-text pattern matching to dependency manifests, public certificates and keys, TLS/SSH configurations, code-signing metadata, and firmware/hardware trust records. Keep discovery read-only and label evidence quality.
2. **Prioritize by consequence:** record data-retention horizon, exposure, criticality, dependency reach, algorithm role (key establishment vs. signature), owner, and upgradeability. Do not collapse these factors into an opaque score.
3. **Prove standardized operations:** use maintained provider implementations for ML-KEM, ML-DSA, and SLH-DSA. A capability listing is not an operation test; an operation test is not a conformance validation.
4. **Plan migration and exceptions:** record target standards profile, vendor support, hybrid requirements where applicable, test evidence, change window, rollback/containment plan, and accountable owner.
5. **Verify after change:** re-scan and compare observed configurations and protocol behavior against the approved target profile. Never silently downgrade when a requested PQC operation is unavailable.

CNSA 2.0 is the NSA suite for National Security Systems; its FAQ specifies ML-KEM-1024 for key establishment and ML-DSA-87 for general digital signatures, with LMS/XMSS also specified for firmware/software signing use cases. Other deployments must select the applicable NIST, sector, contractual, and regional requirements rather than treating CNSA 2.0 as universally binding.

Primary references:
- NSA: https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/
- Joint ONCD/NSA/CISA: https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/
- NSA CNSA Suite 2.0 FAQ: https://www.nsa.gov/Portals/75/documents/CNSA%20Suite%20documents%2009-2026/CSI_CNSA_2.0_FAQ_.pdf\n- NIST IR 8547: https://csrc.nist.gov/pubs/ir/8547/final
- FIPS 203: https://csrc.nist.gov/pubs/fips/203/final
- FIPS 204: https://csrc.nist.gov/pubs/fips/204/final
- FIPS 205: https://csrc.nist.gov/pubs/fips/205/final
