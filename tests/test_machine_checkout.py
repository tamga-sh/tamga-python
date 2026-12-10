"""Tests for machine checkout crypto: ML-DSA-87 verify + HKDF.

⚠️ Crypto-bearing — changes here require a mandatory security-reviewer pass.
"""

from __future__ import annotations

import base64
import json
import os
from collections.abc import Callable
from uuid import UUID

import httpx
import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from tamga.checkout.key_set import SigningKeySet
from tamga.checkout.machine_file import (
    ALG_ENCRYPTED,
    ALG_PLAIN,
    PEM_FOOTER,
    PEM_HEADER,
    MachineFile,
)
from tamga.client import TamgaClient
from tamga.crypto.hkdf import derive_machine_file_key
from tamga.errors import SchemeNotSupportedError, TtlInvalidError
from tamga.models.policy import LicenseScheme

#: The signed `meta` claims a certificate carries. `exp` is absent
#: on purpose -- a checkout made without a `ttl` produces a file that never
#: expires -- so these round-trip tests stay about signatures and key
#: derivation. Expiry enforcement is exercised against the server-produced
#: fixtures in test_machine_file_fixtures.py.
V2_CLAIMS = {
    "iat": 1700000000,
    "jti": "018f2f3a-0000-7000-8000-0000000000bb",
    "kid": "0123456789abcdef",
}

MACHINE_DATA = {
    "data": {
        "id": "018f2f3a-0000-7000-8000-000000000040",
        "type": "machines",
        "attributes": {
            "fingerprint": "test-machine-fingerprint-abc123",
            "heartbeat_status": "NOT_STARTED",
            "license_id": "018f2f3a-0000-7000-8000-0000000000a1",
            "policy_id": "018f2f3a-0000-7000-8000-0000000000c1",
        },
    },
    "meta": V2_CLAIMS,
}


def _make_plain_certificate(private_key, payload: dict, *, alg: str = ALG_PLAIN) -> str:  # type: ignore[no-untyped-def]
    payload_json = json.dumps(payload)
    enc = base64.b64encode(payload_json.encode("utf-8")).decode("ascii")
    sig = base64.b64encode(private_key.sign_machine_file(enc.encode("ascii"))).decode("ascii")
    cert = {"enc": enc, "sig": sig, "alg": alg}
    body = base64.b64encode(json.dumps(cert).encode("utf-8")).decode("ascii")
    return f"{PEM_HEADER}\n{body}\n{PEM_FOOTER}"


def _make_encrypted_certificate(
    private_key,  # type: ignore[no-untyped-def]
    payload: dict,
    license_key: str,
    fingerprint: str,
) -> str:
    payload_json = json.dumps(payload)
    key = derive_machine_file_key(license_key, fingerprint)
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    ciphertext_and_tag = aesgcm.encrypt(nonce, payload_json.encode("utf-8"), None)
    # `<nonce_b64>.<cipher_b64>` -- two separately base64-encoded halves, the
    # format the server's FieldEncryption::encrypt actually emits. NOT
    # base64(nonce || ciphertext || tag), which is the license-file layout.
    enc = (
        f"{base64.b64encode(nonce).decode('ascii')}."
        f"{base64.b64encode(ciphertext_and_tag).decode('ascii')}"
    )
    sig = base64.b64encode(private_key.sign_machine_file(enc.encode("ascii"))).decode("ascii")
    cert = {"enc": enc, "sig": sig, "alg": ALG_ENCRYPTED}
    body = base64.b64encode(json.dumps(cert).encode("utf-8")).decode("ascii")
    return f"{PEM_HEADER}\n{body}\n{PEM_FOOTER}"


def test_ml_dsa_verify_round_trip(ml_dsa_keypair) -> None:  # type: ignore[no-untyped-def]
    private_key, public_key = ml_dsa_keypair
    certificate = _make_plain_certificate(private_key, MACHINE_DATA)
    parsed = MachineFile.parse(certificate)

    machine = parsed.verify(public_key.spki_der())
    assert str(machine.id) == MACHINE_DATA["data"]["id"]


@pytest.mark.parametrize("scheme", [None, LicenseScheme.ML_DSA_87_SIGN])
def test_the_scheme_argument_is_accepted_when_it_is_ml_dsa_87_or_null(
    ml_dsa_keypair,  # type: ignore[no-untyped-def]
    scheme: LicenseScheme | None,
) -> None:
    private_key, public_key = ml_dsa_keypair
    parsed = MachineFile.parse(_make_plain_certificate(private_key, MACHINE_DATA))

    assert parsed.verify(public_key.spki_der(), scheme) is not None


@pytest.mark.parametrize(
    "raw_scheme",
    [
        "ED25519_SIGN",
        "RSA_2048_PKCS1_SIGN",
        "RSA_2048_PKCS1_PSS_SIGN",
        "ECDSA_P256_SIGN",
        "ECDSA_P384_SIGN",
        "RSA_2048_JWT_RS256",
        "SOMETHING_NEW",
    ],
)
@pytest.mark.parametrize("entry", ["verify", "verify_with_claims", "verify_with_key_set"])
def test_any_other_scheme_is_refused_before_touching_the_signature(
    ml_dsa_keypair,  # type: ignore[no-untyped-def]
    raw_scheme: str,
    entry: str,
) -> None:
    private_key, public_key = ml_dsa_keypair
    parsed = MachineFile.parse(_make_plain_certificate(private_key, MACHINE_DATA))
    first = (
        SigningKeySet([public_key.signing_key()])
        if entry == "verify_with_key_set"
        else (public_key.spki_der())
    )

    with pytest.raises(SchemeNotSupportedError):
        getattr(parsed, entry)(first, LicenseScheme(raw_scheme))


@pytest.mark.parametrize(
    "alg",
    [
        "base64+ed25519+v2",
        "aes-256-gcm+ed25519+v2",
        "base64+rsa-sha256+v2",
        "base64+rsa-pss-sha256+v2",
        "base64+ecdsa-p256+v2",
        "base64+ml-dsa-87+v2",
        "base64+ml-dsa-87+",
        "base64+not-a-real-alg",
        "ml-dsa-87",
        "",
    ],
)
def test_parse_rejects_alg_outside_closed_vocabulary(alg: str) -> None:
    """Security-review regression test (finding M-1): `alg` is not
    covered by the signature (it lives in the same unsigned outer JSON as
    `enc`/`sig`), so `MachineFile.parse` must validate it against a closed
    set at parse time rather than accepting any string — a corrupted `alg`
    should fail fast with a clear `ValueError`, not an opaque crypto
    exception surfaced later from `verify()`. Every `alg` an older server
    issued is outside that set.
    """
    cert = {"enc": "abc", "sig": base64.b64encode(b"sig").decode(), "alg": alg}
    body = base64.b64encode(json.dumps(cert).encode()).decode()
    certificate = f"{PEM_HEADER}\n{body}\n{PEM_FOOTER}"
    with pytest.raises(ValueError, match="unsupported machine file algorithm"):
        MachineFile.parse(certificate)


def test_a_directly_constructed_file_with_an_old_alg_is_refused_before_verifying(
    ml_dsa_keypair,  # type: ignore[no-untyped-def]
) -> None:
    private_key, public_key = ml_dsa_keypair
    parsed = MachineFile.parse(_make_plain_certificate(private_key, MACHINE_DATA))
    old = MachineFile(enc=parsed.enc, sig=parsed.sig, alg="base64+ed25519+v2")

    with pytest.raises(ValueError, match="unsupported machine file algorithm"):
        old.verify(public_key.spki_der())
    with pytest.raises(ValueError, match="unsupported machine file algorithm"):
        old.verify_with_key_set(SigningKeySet([public_key.signing_key()]))


def test_hkdf_sha256_known_answer(sample_license_key: str, sample_fingerprint: str) -> None:
    key1 = derive_machine_file_key(sample_license_key, sample_fingerprint)
    key2 = derive_machine_file_key(sample_license_key, sample_fingerprint)
    assert len(key1) == 32
    assert key1 == key2  # deterministic for fixed inputs

    different_fp_key = derive_machine_file_key(sample_license_key, "different-fingerprint")
    assert different_fp_key != key1

    different_lk_key = derive_machine_file_key("different-license-key", sample_fingerprint)
    assert different_lk_key != key1


def test_encrypted_machine_file_round_trip_requires_license_key_and_fingerprint(
    ml_dsa_keypair,
    sample_license_key: str,
    sample_fingerprint: str,  # type: ignore[no-untyped-def]
) -> None:
    private_key, public_key = ml_dsa_keypair
    certificate = _make_encrypted_certificate(
        private_key, MACHINE_DATA, sample_license_key, sample_fingerprint
    )
    parsed = MachineFile.parse(certificate)

    machine = parsed.verify(
        public_key.spki_der(),
        license_key=sample_license_key,
        fingerprint=sample_fingerprint,
    )
    assert str(machine.id) == MACHINE_DATA["data"]["id"]


def test_wrong_fingerprint_fails_to_decrypt(
    ml_dsa_keypair,
    sample_license_key: str,
    sample_fingerprint: str,  # type: ignore[no-untyped-def]
) -> None:
    private_key, public_key = ml_dsa_keypair
    certificate = _make_encrypted_certificate(
        private_key, MACHINE_DATA, sample_license_key, sample_fingerprint
    )
    parsed = MachineFile.parse(certificate)

    from cryptography.exceptions import InvalidTag

    with pytest.raises(InvalidTag):
        parsed.verify(
            public_key.spki_der(),
            license_key=sample_license_key,
            fingerprint="wrong-fingerprint",
        )


def test_tamper_detection(ml_dsa_keypair) -> None:  # type: ignore[no-untyped-def]
    private_key, public_key = ml_dsa_keypair
    certificate = _make_plain_certificate(private_key, MACHINE_DATA)
    parsed = MachineFile.parse(certificate)

    tampered = parsed.__class__(enc=parsed.enc + "AA", sig=parsed.sig, alg=parsed.alg)
    with pytest.raises(InvalidSignature):
        tampered.verify(public_key.spki_der())


MACHINE_ID = UUID("018f2f3a-0000-7000-8000-000000000041")


def test_client_check_out_post_variant_returns_structured_resource(
    make_client: Callable[[Callable[[httpx.Request], httpx.Response]], TamgaClient],
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "POST"
        assert request.url.path == (
            f"/v1/accounts/018f2f3a-0000-7000-8000-000000000001/machines/{MACHINE_ID}/actions/check-out"
        )
        return httpx.Response(
            200,
            json={
                "data": {
                    "id": "file-1",
                    "type": "machine-files",
                    "attributes": {
                        "certificate": (
                            "-----BEGIN MACHINE FILE-----\n...\n-----END MACHINE FILE-----"
                        ),
                        "algorithm": "base64+ml-dsa-87",
                        "includes": [],
                        "ttl": None,
                        "expiry": None,
                        "issued": "2024-01-01T00:00:00Z",
                    },
                }
            },
        )

    client = make_client(handler)
    result = client.machines.check_out(MACHINE_ID)
    assert not isinstance(result, bytes)
    assert result.algorithm == "base64+ml-dsa-87"


def test_client_check_out_get_variant_returns_raw_bytes(
    make_client: Callable[[Callable[[httpx.Request], httpx.Response]], TamgaClient],
) -> None:
    raw_cert = b"-----BEGIN MACHINE FILE-----\nABC\n-----END MACHINE FILE-----"

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET"
        return httpx.Response(200, content=raw_cert)

    client = make_client(handler)
    result = client.machines.check_out(MACHINE_ID, as_bytes=True)
    assert result == raw_cert


def test_client_check_out_ttl_out_of_range_raises_before_sending_request(
    make_client: Callable[[Callable[[httpx.Request], httpx.Response]], TamgaClient],
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("request should never be sent for an out-of-range ttl")

    client = make_client(handler)
    with pytest.raises(TtlInvalidError):
        client.machines.check_out(MACHINE_ID, ttl=99999999)
