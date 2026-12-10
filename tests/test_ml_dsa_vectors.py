"""Licence-file, machine-file and wrong-context conformance against the API's ML-DSA-87 vectors.

⚠️ Crypto-bearing — changes here require a mandatory security-reviewer pass.

``tests/fixtures/ml_dsa/ml_dsa_vectors.json`` was produced by the API's own generator (see that
directory's PROVENANCE.md), never by this SDK. The offline-proof and signed-response vector files
from the same set run in ``test_offline_proof_v3.py`` and ``test_response_signing.py``; this file
also runs the single proof and response cases ``ml_dsa_vectors.json`` carries.

ML-DSA signing is randomised: every check here verifies, none compares signature bytes.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any
from uuid import UUID

import httpx
import pytest
from cryptography.exceptions import InvalidSignature, InvalidTag

from tamga.checkout.key_set import SigningKeySet, UnknownSigningKeyError
from tamga.checkout.license_file import ALG_ENCRYPTED, ALG_PLAIN, LicenseFile
from tamga.checkout.machine_file import MachineFile, MachineFileExpired
from tamga.crypto.ml_dsa import (
    LICENSE_FILE_CONTEXT,
    MACHINE_FILE_CONTEXT,
    OFFLINE_PROOF_CONTEXT,
    SIGNATURE_LENGTH,
    SPKI_LENGTH,
    SPKI_PREFIX,
    VALIDATION_RESPONSE_CONTEXT,
)
from tamga.crypto.ml_dsa import verify as ml_dsa_verify
from tamga.errors import ResponseSignatureInvalidError, SchemeNotSupportedError
from tamga.models.machine import HeartbeatStatus
from tamga.models.policy import LicenseScheme
from tamga.proof import verify_offline_proof_v3
from tamga.response_signing import ResponseSigning, verify_response

FIXTURES = Path(__file__).parent / "fixtures" / "ml_dsa"
VECTORS: dict[str, Any] = json.loads((FIXTURES / "ml_dsa_vectors.json").read_text())
PROOF_EXPECTED: dict[str, Any] = json.loads((FIXTURES / "offline-proof-v3.json").read_text())[
    "expected"
]
KEY_B64: str = VECTORS["key"]["public_key_spki_b64"]
KEY = base64.b64decode(KEY_B64)
OTHER_KEY_B64: str = VECTORS["other_public_key_spki_b64"]
OTHER_KEY = base64.b64decode(OTHER_KEY_B64)
KID: str = VECTORS["key"]["kid"]
KEY_SET = SigningKeySet.from_public_keys([KEY_B64])
LICENSE_KEY: str = VECTORS["licence_file"]["encrypted"]["license_key"]
IAT = 1764460800
NOW = IAT + 60  # just after the vectors' signed iat; exp is 2026-12-01, licence expiry 2026-11-30

LICENSE_CASES = {
    "plain": (VECTORS["licence_file"]["plain"], None),
    "encrypted": (VECTORS["licence_file"]["encrypted"], LICENSE_KEY),
}
MACHINE_CERT: str = VECTORS["machine_file"]["certificate"]
WRONG = VECTORS["wrong_context"]
MACHINE_PAYLOAD: dict[str, Any] = json.loads(VECTORS["machine_file"]["payload_json"])


def test_the_vectors_are_the_ml_dsa_87_set_this_suite_was_written_for() -> None:
    assert VECTORS["algorithm"] == "ml-dsa-87"
    assert VECTORS["version"] == 3
    assert VECTORS["contexts"] == {
        "license_file": LICENSE_FILE_CONTEXT.decode(),
        "machine_file": MACHINE_FILE_CONTEXT.decode(),
        "offline_proof": OFFLINE_PROOF_CONTEXT.decode(),
        "validation_response": VALIDATION_RESPONSE_CONTEXT.decode(),
    }
    assert len(KEY) == SPKI_LENGTH == 2614
    assert KEY.startswith(SPKI_PREFIX)
    assert KEY_SET.kids == (KID,)


# ---------------------------------------------------------------------------- licence file


@pytest.mark.parametrize("name", list(LICENSE_CASES))
def test_a_licence_file_vector_has_the_ml_dsa_alg_and_a_4627_byte_signature(name: str) -> None:
    vector, _ = LICENSE_CASES[name]

    parsed = LicenseFile.parse(vector["certificate"])

    assert parsed.alg == (ALG_ENCRYPTED if name == "encrypted" else ALG_PLAIN)
    assert len(parsed.sig) == SIGNATURE_LENGTH


@pytest.mark.parametrize("name", list(LICENSE_CASES))
def test_a_licence_file_vector_signature_verifies_only_over_the_enc_string_and_its_context(
    name: str,
) -> None:
    vector, _ = LICENSE_CASES[name]
    parsed = LicenseFile.parse(vector["certificate"])
    enc = parsed.enc.encode("ascii")

    assert ml_dsa_verify(KEY, enc, parsed.sig, context=LICENSE_FILE_CONTEXT)
    # The trap: the signed bytes are the base64 *string*, not what it decodes to.
    assert not ml_dsa_verify(
        KEY, base64.b64decode(parsed.enc), parsed.sig, context=LICENSE_FILE_CONTEXT
    )
    assert not ml_dsa_verify(OTHER_KEY, enc, parsed.sig, context=LICENSE_FILE_CONTEXT)
    for other in (MACHINE_FILE_CONTEXT, OFFLINE_PROOF_CONTEXT, VALIDATION_RESPONSE_CONTEXT):
        assert not ml_dsa_verify(KEY, enc, parsed.sig, context=other)


@pytest.mark.parametrize("name", list(LICENSE_CASES))
def test_a_licence_file_vector_verifies_end_to_end(name: str) -> None:
    vector, license_key = LICENSE_CASES[name]
    expected = json.loads(vector["payload_json"])

    license = LicenseFile.parse(vector["certificate"]).verify(KEY, license_key, NOW)

    assert str(license.id) == expected["data"]["id"]
    assert license.attributes["product_id"] == expected["data"]["attributes"]["product_id"]
    assert license.attributes["policy_id"] == expected["data"]["attributes"]["policy_id"]


@pytest.mark.parametrize("name", list(LICENSE_CASES))
def test_a_licence_file_vector_verifies_against_a_key_set_that_holds_its_key(name: str) -> None:
    vector, license_key = LICENSE_CASES[name]
    key_set = SigningKeySet.from_public_keys([OTHER_KEY_B64, KEY_B64])

    verified = LicenseFile.parse(vector["certificate"]).verify_with_key_set(
        key_set, license_key, NOW
    )

    assert verified.key.kid == KID
    assert verified.claims.kid == KID


def test_the_plain_licence_vector_decodes_to_its_documented_payload() -> None:
    vector, _ = LICENSE_CASES["plain"]
    parsed = LicenseFile.parse(vector["certificate"])

    assert base64.b64decode(parsed.enc).decode() == vector["payload_json"]


@pytest.mark.parametrize("name", list(LICENSE_CASES))
def test_a_licence_file_vector_under_the_wrong_key_is_a_signature_failure(name: str) -> None:
    vector, license_key = LICENSE_CASES[name]

    with pytest.raises(InvalidSignature):
        LicenseFile.parse(vector["certificate"]).verify(OTHER_KEY, license_key, NOW)


@pytest.mark.parametrize("name", list(LICENSE_CASES))
def test_a_licence_file_vector_against_a_set_without_its_key_is_an_unknown_key(name: str) -> None:
    vector, license_key = LICENSE_CASES[name]
    stale = SigningKeySet.from_public_keys([OTHER_KEY_B64])

    if name == "plain":
        with pytest.raises(UnknownSigningKeyError) as caught:
            LicenseFile.parse(vector["certificate"]).verify_with_key_set(stale, license_key, NOW)
        assert caught.value.kid == KID
    else:
        # The kid is inside the encrypted payload; without the key it cannot be read, and
        # the failure stays a plain signature failure.
        with pytest.raises(InvalidSignature):
            LicenseFile.parse(vector["certificate"]).verify_with_key_set(stale, None, NOW)


@pytest.mark.parametrize("name", list(LICENSE_CASES))
@pytest.mark.parametrize("flip", ["enc", "sig"])
def test_a_tampered_licence_file_vector_fails_before_the_payload_is_read(
    name: str, flip: str
) -> None:
    vector, license_key = LICENSE_CASES[name]
    parsed = LicenseFile.parse(vector["certificate"])
    if flip == "enc":
        tampered = LicenseFile(enc=parsed.enc[:-4] + "AAAA", sig=parsed.sig, alg=parsed.alg)
    else:
        broken = bytearray(parsed.sig)
        broken[10] ^= 0x01
        tampered = LicenseFile(enc=parsed.enc, sig=bytes(broken), alg=parsed.alg)

    with pytest.raises(InvalidSignature):
        tampered.verify(KEY, license_key, NOW)


def test_a_truncated_signature_is_a_signature_failure() -> None:
    vector, _ = LICENSE_CASES["plain"]
    parsed = LicenseFile.parse(vector["certificate"])

    with pytest.raises(InvalidSignature):
        LicenseFile(enc=parsed.enc, sig=parsed.sig[:-1], alg=parsed.alg).verify(KEY, None, NOW)


def test_the_encrypted_licence_vector_needs_its_licence_key() -> None:
    vector, _ = LICENSE_CASES["encrypted"]

    with pytest.raises(InvalidTag):
        LicenseFile.parse(vector["certificate"]).verify(KEY, "TAMGA-WRONG-KEY", NOW)
    with pytest.raises(ValueError):
        LicenseFile.parse(vector["certificate"]).verify(KEY, None, NOW)


# ---------------------------------------------------------------------------- machine file


def test_the_machine_file_vector_has_the_ml_dsa_alg_and_verifies_under_its_context() -> None:
    parsed = MachineFile.parse(MACHINE_CERT)
    enc = parsed.enc.encode("ascii")

    assert parsed.alg == "base64+ml-dsa-87"
    assert len(parsed.sig) == SIGNATURE_LENGTH
    assert ml_dsa_verify(KEY, enc, parsed.sig, context=MACHINE_FILE_CONTEXT)
    assert not ml_dsa_verify(KEY, enc, parsed.sig, context=LICENSE_FILE_CONTEXT)
    assert base64.b64decode(parsed.enc).decode() == VECTORS["machine_file"]["payload_json"]


def test_the_machine_file_vector_verifies_end_to_end() -> None:
    expected = MACHINE_PAYLOAD["data"]
    attributes = expected["attributes"]

    machine, claims = MachineFile.parse(MACHINE_CERT).verify_with_claims(KEY, now=NOW)

    assert str(machine.id) == expected["id"]
    assert str(machine.license_id) == attributes["license_id"]
    assert str(machine.policy_id) == attributes["policy_id"]
    assert machine.fingerprint == attributes["fingerprint"]
    assert machine.hostname == attributes["hostname"]
    assert machine.platform == attributes["platform"]
    assert machine.owner_id is None
    assert machine.group_id is None
    assert machine.environment_id is None
    assert machine.heartbeat_status is HeartbeatStatus.NOT_STARTED
    assert machine.raw == MACHINE_PAYLOAD
    assert "account_id" not in attributes
    assert claims.kid == KID
    assert claims.iat == MACHINE_PAYLOAD["meta"]["iat"]
    assert claims.exp == MACHINE_PAYLOAD["meta"]["exp"]
    assert claims.jti == MACHINE_PAYLOAD["meta"]["jti"]


@pytest.mark.parametrize("scheme", [None, LicenseScheme.ML_DSA_87_SIGN])
def test_the_machine_file_vector_verifies_against_a_key_set_with_a_null_or_ml_dsa_scheme(
    scheme: LicenseScheme | None,
) -> None:
    key_set = SigningKeySet.from_public_keys([OTHER_KEY_B64, KEY_B64])

    verified = MachineFile.parse(MACHINE_CERT).verify_with_key_set(key_set, scheme, now=NOW)

    assert verified.key.kid == KID
    assert str(verified.machine.policy_id) == MACHINE_PAYLOAD["data"]["attributes"]["policy_id"]
    assert verified.raw_payload == MACHINE_PAYLOAD


def test_the_machine_file_vector_against_a_set_without_its_key_is_an_unknown_key() -> None:
    stale = SigningKeySet.from_public_keys([OTHER_KEY_B64])

    with pytest.raises(UnknownSigningKeyError) as caught:
        MachineFile.parse(MACHINE_CERT).verify_with_key_set(stale, now=NOW)
    assert caught.value.kid == KID


def test_the_machine_file_vector_expires_at_its_signed_exp() -> None:
    exp = MACHINE_PAYLOAD["meta"]["exp"]

    MachineFile.parse(MACHINE_CERT).verify(KEY, now=exp + 1)
    with pytest.raises(MachineFileExpired):
        MachineFile.parse(MACHINE_CERT).verify(KEY, now=exp + 61)


@pytest.mark.parametrize(
    "raw_scheme",
    [
        "ED25519_SIGN",
        "RSA_2048_PKCS1_SIGN",
        "ECDSA_P256_SIGN",
        "ECDSA_P384_SIGN",
        "RSA_2048_JWT_RS256",
    ],
)
def test_the_machine_file_vector_is_refused_for_any_other_scheme(raw_scheme: str) -> None:
    with pytest.raises(SchemeNotSupportedError):
        MachineFile.parse(MACHINE_CERT).verify(KEY, LicenseScheme(raw_scheme), now=NOW)


def test_the_machine_file_vector_under_the_wrong_key_fails() -> None:
    with pytest.raises(InvalidSignature):
        MachineFile.parse(MACHINE_CERT).verify(OTHER_KEY, now=NOW)


def test_a_tampered_machine_file_vector_fails_the_signature() -> None:
    parsed = MachineFile.parse(MACHINE_CERT)
    tampered = MachineFile(enc=parsed.enc[:-4] + "AAAA", sig=parsed.sig, alg=parsed.alg)

    with pytest.raises(InvalidSignature):
        tampered.verify(KEY, now=NOW)


# --------------------------------------------------------------- wrong context / cross kind


def test_the_wrong_context_set_is_the_one_this_suite_was_written_for() -> None:
    assert sorted(WRONG) == [
        "description",
        "licence_file_signed_as_machine_file",
        "machine_file_signed_as_licence_file",
        "machine_file_signed_with_empty_context",
        "offline_proofs",
        "validation_responses",
    ]
    assert sorted(WRONG["offline_proofs"]) == [
        "signed_as_licence_file",
        "signed_with_empty_context",
    ]


def test_a_machine_file_signed_under_the_licence_context_is_rejected() -> None:
    parsed = MachineFile.parse(WRONG["machine_file_signed_as_licence_file"])

    with pytest.raises(InvalidSignature):
        parsed.verify(KEY, now=NOW)
    with pytest.raises(InvalidSignature):
        parsed.verify_with_key_set(KEY_SET, now=NOW)


def test_a_licence_file_signed_under_the_machine_context_is_rejected() -> None:
    parsed = LicenseFile.parse(WRONG["licence_file_signed_as_machine_file"])

    with pytest.raises(InvalidSignature):
        parsed.verify(KEY, None, NOW)
    with pytest.raises(InvalidSignature):
        parsed.verify_with_key_set(KEY_SET, None, NOW)


def test_a_machine_file_signed_with_an_empty_context_is_rejected() -> None:
    parsed = MachineFile.parse(WRONG["machine_file_signed_with_empty_context"])

    with pytest.raises(InvalidSignature):
        parsed.verify(KEY, now=NOW)


@pytest.mark.parametrize("name", ["signed_as_licence_file", "signed_with_empty_context"])
def test_an_offline_proof_signed_under_another_context_is_rejected(name: str) -> None:
    with pytest.raises(InvalidSignature):
        verify_offline_proof_v3(
            WRONG["offline_proofs"][name],
            KEY_SET,
            account_id=PROOF_EXPECTED["account_id"],
            machine_id=PROOF_EXPECTED["machine_id"],
            fingerprint=PROOF_EXPECTED["fingerprint"],
            max_age=86400,
            now=IAT + 3600,
        )


def _relabel(certificate: str, kind: str) -> str:
    lines = certificate.strip().splitlines()
    return "\n".join([f"-----BEGIN {kind}-----", *lines[1:-1], f"-----END {kind}-----"])


def test_a_genuine_machine_file_is_rejected_by_the_licence_file_verifier() -> None:
    """The caller's kind picks the context; the unsigned BEGIN label never does."""
    with pytest.raises(ValueError, match="BEGIN LICENSE FILE"):
        LicenseFile.parse(MACHINE_CERT)

    # Relabelled so the label check passes, it still fails: the licence verifier only ever
    # uses the licence-file context, whatever the label said.
    relabelled = LicenseFile.parse(_relabel(MACHINE_CERT, "LICENSE FILE"))
    with pytest.raises(InvalidSignature):
        relabelled.verify(KEY, None, NOW)
    with pytest.raises(InvalidSignature):
        relabelled.verify_with_key_set(KEY_SET, None, NOW)


@pytest.mark.parametrize("name", list(LICENSE_CASES))
def test_a_genuine_licence_file_is_rejected_by_the_machine_file_verifier(name: str) -> None:
    vector, license_key = LICENSE_CASES[name]

    with pytest.raises(ValueError, match="BEGIN MACHINE FILE"):
        MachineFile.parse(vector["certificate"])

    relabelled = MachineFile.parse(_relabel(vector["certificate"], "MACHINE FILE"))
    with pytest.raises(InvalidSignature):
        relabelled.verify(KEY, license_key=license_key, fingerprint="f" * 64, now=NOW)
    with pytest.raises(InvalidSignature):
        relabelled.verify_with_key_set(
            KEY_SET, license_key=license_key, fingerprint="f" * 64, now=NOW
        )


def test_an_unknown_context_is_a_programming_error_not_a_verdict() -> None:
    parsed = LicenseFile.parse(LICENSE_CASES["plain"][0]["certificate"])

    for context in (b"", b"tamga/license-file/v2", b"tamga/license-file/v1\x00"):
        with pytest.raises(ValueError, match="unknown ML-DSA-87 context"):
            ml_dsa_verify(KEY, parsed.enc.encode("ascii"), parsed.sig, context=context)


# ---------------------------------------------------- the proof and response in this file


def test_the_offline_proof_vector_in_this_file_verifies() -> None:
    proof = VECTORS["offline_proof"]

    verified = verify_offline_proof_v3(
        proof["proof"],
        KEY_SET,
        account_id=PROOF_EXPECTED["account_id"],
        machine_id=PROOF_EXPECTED["machine_id"],
        fingerprint=PROOF_EXPECTED["fingerprint"],
        license_id=PROOF_EXPECTED["license_id"],
        product_id=PROOF_EXPECTED["product_id"],
        dataset=PROOF_EXPECTED["dataset"],
        max_age=86400,
        now=IAT + 3600,
    )

    assert verified.payload == json.loads(proof["payload_json"])


def _response_for(case: dict[str, Any]) -> tuple[httpx.Response, str, bytes | None]:
    request = case["request"]
    body = request["body"].encode() if request["body"] is not None else None
    nonce = request["headers"]["Tamga-Accept-Signature"].split('nonce="')[1].rstrip('"')
    response = httpx.Response(
        case["response"]["status"],
        content=case["response"]["envelope"].encode(),
        request=httpx.Request(
            request["method"], "https://api.example.test" + request["path"], content=body
        ),
    )
    return response, nonce, body


def test_the_signed_validation_vector_in_this_file_verifies() -> None:
    case = VECTORS["signed_validation"]
    response, nonce, body = _response_for(case)

    verified = verify_response(response, ResponseSigning(key_set=KEY_SET), nonce, body)

    assert verified.content == case["response"]["body"].encode()
    assert json.loads(verified.content)["data"]["id"] == str(UUID(PROOF_EXPECTED["license_id"]))


def test_the_signed_validation_vector_under_the_offline_proof_context_is_rejected() -> None:
    (case,) = WRONG["validation_responses"]
    response, nonce, body = _response_for(case)

    with pytest.raises(ResponseSignatureInvalidError, match=r"\(signature\)"):
        verify_response(response, ResponseSigning(key_set=KEY_SET), nonce, body)


# --------------------------------------------------------------------- old formats refused

OLD_ALGS = [
    "base64+ed25519",
    "base64+ed25519+v2",
    "aes-256-gcm+ed25519+v2",
    "base64+rsa-sha256+v2",
    "base64+rsa-pss-sha256+v2",
    "base64+ecdsa-p256+v2",
    "base64+ecdsa-p384-sha384",
    "aes-256-gcm+ecdsa-p384-sha384",
    "base64+ml-dsa-87+v2",
    "BASE64+ML-DSA-87",
    "base64+ml-dsa-65",
    "ml-dsa-87",
]


def _rewrap(certificate: str, alg: str) -> str:
    lines = certificate.strip().splitlines()
    cert = json.loads(base64.b64decode("".join(lines[1:-1])))
    cert["alg"] = alg
    body = base64.b64encode(json.dumps(cert).encode()).decode()
    return f"{lines[0]}\n{body}\n{lines[-1]}"


@pytest.mark.parametrize("alg", OLD_ALGS + ["unknown", ""])
def test_a_genuinely_signed_licence_file_under_an_old_or_unknown_alg_is_refused(alg: str) -> None:
    vector, _ = LICENSE_CASES["plain"]

    with pytest.raises(ValueError, match="unsupported license file algorithm"):
        LicenseFile.parse(_rewrap(vector["certificate"], alg))


@pytest.mark.parametrize("alg", OLD_ALGS + ["unknown", ""])
def test_a_genuinely_signed_machine_file_under_an_old_or_unknown_alg_is_refused(alg: str) -> None:
    with pytest.raises(ValueError, match="unsupported machine file algorithm"):
        MachineFile.parse(_rewrap(MACHINE_CERT, alg))


def test_swapping_a_plain_vector_to_the_encrypted_alg_does_not_verify_or_decrypt() -> None:
    """`alg` is outside the signature, so a relabelled file must still fail closed."""
    vector, _ = LICENSE_CASES["plain"]
    relabelled = LicenseFile.parse(_rewrap(vector["certificate"], ALG_ENCRYPTED))

    with pytest.raises((InvalidTag, ValueError)):
        relabelled.verify(KEY, LICENSE_KEY, NOW)
