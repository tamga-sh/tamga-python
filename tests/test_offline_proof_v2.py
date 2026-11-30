"""Offline proof v2 (contract A6), against the shared golden vectors and edge cases."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519

from tamga.checkout import (
    FingerprintMismatch,
    LicenseMismatch,
    LicenseSuspended,
    ProductMismatch,
    ProofNotYetValid,
    ProofTooOld,
    SigningKeySet,
)
from tamga.checkout.errors import ProofMismatch
from tamga.checkout.key_set import NoUsableSigningKeyError
from tamga.proof import MAX_AGE_UNLIMITED, VerifiedProofV2, verify_offline_proof_v2

VECTORS = json.loads(
    (Path(__file__).parent / "fixtures" / "hardening" / "offline-proof-v2.json").read_text()
)
CASES = {case["name"]: case for case in VECTORS["cases"]}
EXPECTED = VECTORS["expected"]
CREATED = 1764460800
KEY_SET = SigningKeySet.from_public_keys([VECTORS["public_key_b64"]])


def _verify(proof: str, **overrides: Any) -> VerifiedProofV2:
    kwargs: dict[str, Any] = {
        "account_id": UUID(EXPECTED["account_id"]),
        "machine_id": UUID(EXPECTED["machine_id"]),
        "fingerprint": EXPECTED["fingerprint"],
        "max_age": 86400,
        "now": CREATED + 3600,
    }
    kwargs.update(overrides)
    return verify_offline_proof_v2(proof, KEY_SET, **kwargs)


def test_the_vector_file_has_the_seven_agreed_cases() -> None:
    # A parametrised test over an emptied list passes vacuously; pin the count.
    assert sorted(CASES) == sorted(
        [
            "valid",
            "too_old",
            "issued_in_future",
            "other_product",
            "suspended_licence",
            "signed_by_unknown_key",
            "payload_swapped_signature_kept",
        ]
    )
    assert VECTORS["kid"] == "fa2c5e76886abdef"


def test_vector_valid() -> None:
    assert CASES["valid"]["expect"].startswith("OK at now=1764460800+3600 with max_age=86400")

    result = _verify(
        CASES["valid"]["proof"],
        license_id=EXPECTED["license_id"],
        product_id=EXPECTED["product_id"],
        dataset=EXPECTED["dataset"],
    )

    assert result.kid == VECTORS["kid"]
    assert result.iat == CREATED
    assert result.license["product_id"] == EXPECTED["product_id"]
    assert result.dataset == EXPECTED["dataset"]
    assert result.payload["v"] == 2
    assert result.key.kid == VECTORS["kid"]


def test_vector_too_old() -> None:
    assert CASES["too_old"]["expect"].startswith("PROOF_TOO_OLD at now=1764460800")

    with pytest.raises(ProofTooOld) as caught:
        _verify(CASES["too_old"]["proof"], now=CREATED)

    assert caught.value.code == "PROOF_TOO_OLD"


def test_vector_issued_in_future() -> None:
    assert CASES["issued_in_future"]["expect"].startswith("PROOF_NOT_YET_VALID at now=1764460800")

    with pytest.raises(ProofNotYetValid) as caught:
        _verify(CASES["issued_in_future"]["proof"], now=CREATED)

    assert caught.value.code == "PROOF_NOT_YET_VALID"


def test_vector_other_product() -> None:
    assert CASES["other_product"]["expect"].startswith("PRODUCT_MISMATCH")

    with pytest.raises(ProductMismatch):
        _verify(CASES["other_product"]["proof"], product_id=EXPECTED["product_id"])


def test_vector_suspended_licence() -> None:
    assert CASES["suspended_licence"]["expect"] == "LICENSE_SUSPENDED"

    with pytest.raises(LicenseSuspended) as caught:
        _verify(CASES["suspended_licence"]["proof"])

    assert caught.value.code == "LICENSE_SUSPENDED"


def test_vector_signed_by_unknown_key() -> None:
    assert CASES["signed_by_unknown_key"]["expect"].startswith("SIGNATURE_INVALID")

    with pytest.raises(InvalidSignature):
        _verify(CASES["signed_by_unknown_key"]["proof"])


def test_vector_payload_swapped_signature_kept_fails_before_the_payload_is_read() -> None:
    assert CASES["payload_swapped_signature_kept"]["expect"].startswith("SIGNATURE_INVALID")

    with pytest.raises(InvalidSignature):
        _verify(CASES["payload_swapped_signature_kept"]["proof"], dataset={"nonce": "attacker"})


# ------------------------------------------------------------------ edges


def test_the_proof_boundary_values_of_iat_and_max_age() -> None:
    proof = CASES["valid"]["proof"]
    _verify(proof, now=CREATED + 86400)  # exactly max_age
    with pytest.raises(ProofTooOld):
        _verify(proof, now=CREATED + 86401)
    _verify(proof, now=CREATED - 60)  # tolerance
    with pytest.raises(ProofNotYetValid):
        _verify(proof, now=CREATED - 61)


def test_max_age_is_required_and_unlimited_must_be_spelled_out() -> None:
    with pytest.raises(TypeError):
        verify_offline_proof_v2(  # type: ignore[call-arg]
            CASES["valid"]["proof"],
            KEY_SET,
            account_id=UUID(EXPECTED["account_id"]),
            machine_id=UUID(EXPECTED["machine_id"]),
            fingerprint=EXPECTED["fingerprint"],
            now=CREATED,
        )

    _verify(CASES["too_old"]["proof"], max_age=MAX_AGE_UNLIMITED, now=CREATED)


@pytest.mark.parametrize("bad", [-1, True, 1.5, "forever"])
def test_a_nonsense_max_age_is_rejected_not_treated_as_unlimited(bad: object) -> None:
    with pytest.raises(ValueError, match="max_age"):
        _verify(CASES["valid"]["proof"], max_age=bad)


def test_the_expected_identity_must_match() -> None:
    proof = CASES["valid"]["proof"]
    with pytest.raises(ProofMismatch):
        _verify(proof, account_id=UUID(int=1))
    with pytest.raises(ProofMismatch):
        _verify(proof, machine_id=UUID(int=1))
    with pytest.raises(FingerprintMismatch):
        _verify(proof, fingerprint="0" * 64)
    with pytest.raises(LicenseMismatch):
        _verify(proof, license_id=UUID(int=1))
    with pytest.raises(ProofMismatch):
        _verify(proof, dataset={"nonce": "other"})


def test_the_verifier_nonce_dataset_is_deep_compared() -> None:
    _verify(CASES["valid"]["proof"], dataset={"nonce": "verifier-nonce-123"})
    with pytest.raises(ProofMismatch):
        _verify(CASES["valid"]["proof"], dataset={"nonce": "verifier-nonce-123", "x": 1})


@pytest.mark.parametrize(
    "mangle",
    [
        lambda p: p.replace("v2.", "v1.", 1),
        lambda p: p + ".extra",
        lambda p: p.rsplit(".", 1)[0],
        lambda p: p.replace(".", "..", 1),
        lambda p: "v2." + "A" * 5 + ".",
        lambda p: p.replace("v2.", "v2.===", 1),
        lambda p: "",
    ],
)
def test_malformed_proof_strings_are_value_errors(mangle: Any) -> None:
    with pytest.raises(ValueError, match="malformed proof"):
        _verify(mangle(CASES["valid"]["proof"]))


def test_an_empty_key_set_is_reported_as_such() -> None:
    with pytest.raises(NoUsableSigningKeyError):
        verify_offline_proof_v2(
            CASES["valid"]["proof"],
            SigningKeySet(),
            account_id=UUID(EXPECTED["account_id"]),
            machine_id=UUID(EXPECTED["machine_id"]),
            fingerprint=EXPECTED["fingerprint"],
            max_age=MAX_AGE_UNLIMITED,
            now=CREATED,
        )


def _signed(
    private: ed25519.Ed25519PrivateKey, payload: dict[str, Any]
) -> tuple[str, SigningKeySet]:
    middle = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode())
    middle_s = middle.rstrip(b"=").decode()
    sig = base64.urlsafe_b64encode(private.sign(middle_s.encode())).rstrip(b"=").decode()
    pk = base64.b64encode(private.public_key().public_bytes_raw()).decode()
    return f"v2.{middle_s}.{sig}", SigningKeySet.from_public_keys([pk])


def _payload(**changes: Any) -> dict[str, Any]:
    base = json.loads(CASES["valid"]["payload_json"])
    base.update(changes)
    return base


def test_a_signed_payload_with_the_wrong_version_is_refused() -> None:
    private = ed25519.Ed25519PrivateKey.generate()
    proof, keys = _signed(private, _payload(v=1))

    with pytest.raises(ValueError, match="version"):
        verify_offline_proof_v2(
            proof,
            keys,
            account_id=UUID(EXPECTED["account_id"]),
            machine_id=UUID(EXPECTED["machine_id"]),
            fingerprint=EXPECTED["fingerprint"],
            max_age=MAX_AGE_UNLIMITED,
            now=CREATED,
        )


@pytest.mark.parametrize("field", ["account", "machine", "license", "iat", "dataset"])
def test_a_signed_payload_missing_a_section_is_a_payload_error(field: str) -> None:
    private = ed25519.Ed25519PrivateKey.generate()
    payload = _payload()
    del payload[field]
    proof, keys = _signed(private, payload)

    with pytest.raises(ValueError, match="malformed proof"):
        verify_offline_proof_v2(
            proof,
            keys,
            account_id=UUID(EXPECTED["account_id"]),
            machine_id=UUID(EXPECTED["machine_id"]),
            fingerprint=EXPECTED["fingerprint"],
            max_age=MAX_AGE_UNLIMITED,
            now=CREATED,
        )


def test_v1_proof_result_has_an_optional_v2_string() -> None:
    from tamga.proof import ProofResult

    result = ProofResult.parse(
        "v1x0." + base64.b64encode(b"sig").decode(),
        account_id=UUID(int=1),
        machine_id=UUID(int=2),
        fingerprint="fp",
        dataset={},
        proof_v2=CASES["valid"]["proof"],
    )
    assert result.proof_v2 == CASES["valid"]["proof"]
    assert (
        ProofResult.parse(
            "v1x0." + base64.b64encode(b"sig").decode(),
            account_id=UUID(int=1),
            machine_id=UUID(int=2),
            fingerprint="fp",
            dataset={},
        ).proof_v2
        is None
    )


def test_a_signature_segment_with_a_trailing_newline_is_rejected() -> None:
    # `$` matches before a trailing newline and urlsafe_b64decode ignores it, which would
    # make the signature malleable.
    with pytest.raises(ValueError, match="malformed proof"):
        _verify(CASES["valid"]["proof"] + "\n")
