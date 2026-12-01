"""Opt-in, synthetic-only cryptographic readiness research spike.

No filesystem or network collection, private keys, case data, or changes to Module A.
Callers supply metadata in memory; the executable demo uses fixed fictional assets.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass

METHOD = "crypto-readiness-exploration/0.1.0"
USES = frozenset({"key_establishment", "signature", "authentication", "symmetric_encryption", "hash"})
CLASSICAL = frozenset({"RSA", "ECDSA", "Ed25519", "ECDH", "X25519", "DH", "DSA"})
PQC_USES = {
    "ML-KEM": frozenset({"key_establishment"}),
    "ML-DSA": frozenset({"signature", "authentication"}),
    "SLH-DSA": frozenset({"signature", "authentication"}),
}
SYMMETRIC_USES = {"AES": frozenset({"symmetric_encryption"}), "SHA-256": frozenset({"hash"})}
COMPATIBLE = {
    "RSA": frozenset({"key_establishment", "signature", "authentication"}),
    "ECDSA": frozenset({"signature", "authentication"}),
    "Ed25519": frozenset({"signature", "authentication"}),
    "DSA": frozenset({"signature", "authentication"}),
    "ECDH": frozenset({"key_establishment"}),
    "X25519": frozenset({"key_establishment"}),
    "DH": frozenset({"key_establishment"}),
}
CRITICALITY = frozenset({"high", "medium", "low", "unknown"})
MAX_RECORDS = 1000


@dataclass(frozen=True)
class Observation:
    """Fictional opaque asset/evidence identifiers; algorithm metadata, not key material."""

    asset_id: str
    evidence_id: str
    use: str
    algorithm: str
    key_bits: int | None = None
    criticality: str = "unknown"
    confidentiality_years: int | None = None


def _validate(row: Observation) -> None:
    if not isinstance(row, Observation):
        raise ValueError("invalid observation")
    for value in (row.asset_id, row.evidence_id):
        if not isinstance(value, str) or not re.fullmatch(r"SYN-[A-Z0-9-]{1,32}", value):
            raise ValueError("synthetic opaque identifier required")
    if row.use not in USES or row.criticality not in CRITICALITY:
        raise ValueError("unsupported purpose or criticality")
    if row.algorithm not in CLASSICAL | PQC_USES.keys() | SYMMETRIC_USES.keys() | {"unknown"}:
        raise ValueError("unsupported algorithm; use unknown")
    for value, limit in ((row.key_bits, 16384), (row.confidentiality_years, 100)):
        if value is not None and (type(value) is not int or not 0 < value <= limit):
            raise ValueError("invalid numeric metadata")


def _assess(row: Observation) -> dict:
    alg, use = row.algorithm, row.use
    purposes = COMPATIBLE | PQC_USES | SYMMETRIC_USES
    consistent = use in purposes.get(alg, ())
    rsa_scenario = "unknown"
    quantum = "unknown"
    hygiene = "not_assessed"
    priority = "investigate"
    if consistent:
        rsa_scenario = "affected_if_rsa_broken" if alg == "RSA" else "not_directly_affected"
        if alg in CLASSICAL:
            quantum = "quantum_vulnerable_public_key"
            priority = "plan_migration"
            if use == "key_establishment" and (
                row.criticality == "high"
                or (row.confidentiality_years is not None and row.confidentiality_years >= 5)
            ):
                priority = "prioritise_migration"
            if row.criticality == "unknown" or (
                use == "key_establishment" and row.confidentiality_years is None
            ):
                priority = "establish_context"
            if alg == "RSA" and row.key_bits is not None:
                hygiene = "legacy_key_size" if row.key_bits < 2048 else "no_size_issue_identified"
                if row.key_bits < 2048:
                    priority = "review_legacy_key"
        elif alg in PQC_USES:
            quantum = "pqc_algorithm_observed"
            priority = "verify_implementation_and_protocol"
        else:
            quantum = "outside_public_key_assessment"
            priority = "separate_symmetric_or_hash_review"
    return {
        "asset_id": row.asset_id,
        "evidence_id": row.evidence_id,
        "use": use,
        "algorithm": alg,
        "key_bits": row.key_bits,
        "criticality": row.criticality,
        "confidentiality_years": row.confidentiality_years,
        "coverage": "assessed_metadata" if consistent else "not_assessed",
        "rsa_break_scenario": rsa_scenario,
        "quantum_exposure": quantum,
        "key_size_observation": hygiene,
        "migration_priority": priority,
    }


def assess(rows: list[Observation]) -> dict:
    """Deterministic assessment of supplied synthetic metadata, not a security attestation."""
    if not isinstance(rows, list) or len(rows) > MAX_RECORDS:
        raise ValueError("invalid observation batch")
    seen: set[str] = set()
    results = []
    for row in rows:
        _validate(row)
        if row.evidence_id in seen:
            raise ValueError("duplicate evidence identifier")
        seen.add(row.evidence_id)
        results.append(_assess(row))
    results.sort(key=lambda item: (item["asset_id"], item["evidence_id"]))
    return {
        "schema": "tripline.crypto-readiness-exploration/v1",
        "method": METHOD,
        "synthetic_only": True,
        "release_status": "unsigned_experimental_not_case_report",
        "scope": "supplied metadata only; estate coverage unknown",
        "rsa_break": "hypothetical_not_verified",
        "compromise": "not_assessed",
        "counts": {
            "observations": len(results),
            "metadata_assessed": sum(r["coverage"] == "assessed_metadata" for r in results),
            "not_assessed": sum(r["coverage"] == "not_assessed" for r in results),
        },
        "observations": results,
    }


def synthetic_demo() -> dict:
    return assess([
        Observation("SYN-LIS", "SYN-01", "signature", "RSA", 2048, "high"),
        Observation("SYN-LIS", "SYN-02", "key_establishment", "X25519", 255, "high", 10),
        Observation("SYN-SSH", "SYN-03", "authentication", "Ed25519", 256, "medium"),
        Observation("SYN-LEGACY", "SYN-04", "signature", "RSA", 1024, "medium"),
        Observation("SYN-LAB", "SYN-05", "key_establishment", "ML-KEM", None, "high", 10),
        Observation("SYN-LAB", "SYN-06", "signature", "ML-DSA", None, "medium"),
        Observation("SYN-STORE", "SYN-07", "symmetric_encryption", "AES", 256, "high", 10),
        Observation("SYN-ERP", "SYN-08", "key_establishment", "unknown"),
    ])


if __name__ == "__main__":
    print(json.dumps(synthetic_demo(), indent=2, sort_keys=True))
