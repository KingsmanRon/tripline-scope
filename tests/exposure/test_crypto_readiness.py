"""Synthetic-only research spike: deterministic assessment and conservative boundaries."""
import json

import pytest

from tripline_scope.exposure.crypto_readiness import Observation, assess, synthetic_demo


def observation(algorithm, use="signature", **kwargs):
    return Observation("SYN-ASSET", "SYN-EVIDENCE", use, algorithm, **kwargs)


def result(algorithm, use="signature", **kwargs):
    return assess([observation(algorithm, use, **kwargs)])["observations"][0]


def test_rsa_scenario_is_not_quantum_safety():
    rsa = result("RSA", key_bits=2048)
    assert rsa["rsa_break_scenario"] == "affected_if_rsa_broken"
    assert rsa["quantum_exposure"] == "quantum_vulnerable_public_key"
    for alg in ("Ed25519", "ECDSA"):
        row = result(alg)
        assert row["rsa_break_scenario"] == "not_directly_affected"
        assert row["quantum_exposure"] == "quantum_vulnerable_public_key"


def test_key_establishment_is_separate_from_signature():
    row = result("X25519", "key_establishment", criticality="high", confidentiality_years=10)
    assert row["migration_priority"] == "prioritise_migration"
    assert result("ML-KEM")["coverage"] == "not_assessed"
    assert result("ML-DSA", "key_establishment")["coverage"] == "not_assessed"


@pytest.mark.parametrize("algorithm,use", [
    ("ML-KEM", "key_establishment"), ("ML-DSA", "signature"), ("SLH-DSA", "signature"),
])
def test_pqc_metadata_is_not_protocol_assurance(algorithm, use):
    row = result(algorithm, use)
    assert row["quantum_exposure"] == "pqc_algorithm_observed"
    assert row["migration_priority"] == "verify_implementation_and_protocol"


def test_unknown_is_not_a_pass():
    row = result("unknown")
    assert row["coverage"] == "not_assessed"
    assert row["quantum_exposure"] == "unknown"
    assert row["rsa_break_scenario"] == "unknown"
    assert result("RSA")["key_size_observation"] == "not_assessed"


def test_legacy_key_and_symmetric_scope():
    assert result("RSA", key_bits=1024)["key_size_observation"] == "legacy_key_size"
    assert result("AES", "symmetric_encryption")["quantum_exposure"] == "outside_public_key_assessment"


def test_empty_inventory_is_not_clean_estate():
    report = assess([])
    assert report["scope"].endswith("estate coverage unknown")
    assert report["compromise"] == "not_assessed"


def test_deterministic_and_duplicate_rejected():
    first = observation("RSA")
    second = Observation("SYN-OTHER", "SYN-SECOND", "signature", "Ed25519")
    assert assess([first, second]) == assess([second, first])
    with pytest.raises(ValueError, match="duplicate"):
        assess([first, first])


@pytest.mark.parametrize("row", [
    Observation("real-host.example", "SYN-ID", "signature", "RSA"),
    observation("-----BEGIN PRIVATE KEY-----"),
    observation("RSA", key_bits=True),
    observation("RSA", key_bits=0),
    observation("RSA", confidentiality_years=-1),
])
def test_bad_metadata_rejected_without_echo(row):
    with pytest.raises(ValueError) as error:
        assess([row])
    assert "PRIVATE KEY" not in str(error.value)
    assert "real-host" not in str(error.value)


def test_demo_is_explicitly_synthetic_and_unsigned():
    report = synthetic_demo()
    assert report["counts"] == {"observations": 8, "metadata_assessed": 7, "not_assessed": 1}
    assert report["synthetic_only"] is True
    assert report["rsa_break"] == "hypothetical_not_verified"
    assert report["release_status"] == "unsigned_experimental_not_case_report"
    assert json.dumps(report, sort_keys=True) == json.dumps(synthetic_demo(), sort_keys=True)
