# Cryptographic readiness — research spike (not a release)

Base: main at af12c5181a205687da138e31d838882e1eff0ca0.
Goal: test whether Tripline can turn evidence of cryptographic dependencies into an actionable migration inventory for healthcare and enterprise customers. The RSA-break scenario is a hypothetical stress test, not an assertion that RSA-2048 has been broken.

## Current branch

An isolated, deterministic Python assessment engine next to Module A, with an eight-observation synthetic demo and focused regression tests. It takes in-memory metadata only and does not inspect a customer system, accept external files, probe endpoints, touch private keys, change existing exposure reports or modify the workbench. The output is deliberately unsigned, not a case report, and must not be presented as verified evidence or compliance certification.

From an existing development checkout:
```sh
PYTHONPATH=src python -m tripline_scope.exposure.crypto_readiness
python -m pytest -q tests/exposure/test_crypto_readiness.py
```

### Evidence model and policy

One record per opaque asset/evidence id and cryptographic purpose (key establishment, signature, authentication, symmetric encryption or hash). Algorithm and optional key size, asset criticality and confidentiality lifetime are explicit. Missing or contradictory algorithm-purpose evidence remains not assessed. The demo reports metadata coverage, not percentage of enterprise estate covered. Separate hypothetical RSA-only impact from quantum-vulnerable public-key algorithms, conventional key-size hygiene and migration priority. Ed25519/ECDSA are not directly affected by an RSA-only break but remain quantum vulnerable. TLS version, certificate signing algorithm, endpoint key type and key exchange are separate observations; TLS 1.3 alone does not imply quantum readiness. ML-KEM is key establishment; ML-DSA/SLH-DSA are signatures. Seeing one algorithm is not proof of safe negotiation, implementation or compliance. The five-year confidentiality threshold is an illustrative research heuristic, not a NIST threshold. No score implies compromise or absence of compromise.

## Next experiments (not implemented)

1. Approved public certificate and public SSH key exports: parse in memory using existing cryptography dependency; extract public algorithm, size, usage, validity and certificate-chain signature separately, reject private key input; never retain raw keys, names, certificates or credential values. Test synthetic RSA, EC, Ed25519, malformed, expired and unsupported artifacts. Test TLS termination versus upstream, configured versus observed usage and RSA certificate versus ECDHE session.
2. Explicit inventory exports for TLS/SSH settings, HSM/KMS metadata, application/library and database dependencies, code-signing, backups and vendor roadmaps. No key export, authentication, active scanning, package installation or outbound traffic. Use existing manifest budget, walker, offline guard and custody registration; preserve exclusions, symlink rejection, source hashes, case-local HMAC references, encrypted work files and redaction.
3. Design opt-in Module A controls for crypto inventory coverage, legacy configuration, public-key migration, long-lived confidentiality and agility/vendor readiness. Track unknowns and unsupported parsers, evidence dates, owners, confidence, dependency edges, business criticality and migration waves; distinguish policy from observation. Validate against NIST references and version policy explicitly; no invented compliance score.
4. Integrate with existing report model, deterministic canonical bytes, report diff, approval separation, audit, release signatures and offline verifier. Add workbench view only for released verified evidence; no raw material or automatic key rotation. Keep existing healthcare and enterprise outputs byte-identical when not opted in. The existing Tripline Ed25519 report/release signing and verifier themselves need a future versioned crypto-agility design (dual verification/transition, preserve old evidence); do not change them in this spike.
5. Build synthetic estate with known inventory and coverage gaps: hospital LIS/PACS, database/backup, VPN/SSH, enterprise ERP and code-signing. Measure precision/recall against ground truth, unknowns, runtime, memory and leak checks; prove identical inputs yield identical output, no source writes, no network access and no report leakage. Test offline install and full regression suite before a controlled customer pilot. No real-world readiness or procurement claim until these gates pass.

## References

- NIST NCCoE Migration to PQC, cryptographic discovery and risk management: https://www.nccoe.nist.gov/applied-cryptography/migration-to-pqc
- NIST PQC project, FIPS 203/204/205: https://csrc.nist.gov/Projects/Post-Quantum-Cryptography
- NIST announcement of three standards: https://csrc.nist.gov/news/2024/postquantum-cryptography-fips-approved
- NIST October 2026 transition guidance and long-lived confidentiality prioritisation: https://www.nist.gov/news-events/news/2026/10/nist-report-provides-guidelines-transition-post-quantum-cryptography

## Release boundary

Research only. No production use, main merge, release bundle, dependency additions, migrations, real customer data, changes to signing, or external integrations. The branch is a starting point for exploring the commercial and engineering feasibility of cryptographic readiness, not a production scanner.
