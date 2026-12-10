"""``tamga.crypto.ml_dsa``: strict key/signature encodings, context strings and the ``kid``.

⚠️ Crypto-bearing — changes here require a mandatory security-reviewer pass.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from tamga.crypto import ml_dsa
from tamga.crypto.ml_dsa import (
    CONTEXTS,
    LICENSE_FILE_CONTEXT,
    MACHINE_FILE_CONTEXT,
    OFFLINE_PROOF_CONTEXT,
    SIGNATURE_LENGTH,
    SPKI_LENGTH,
    SPKI_PREFIX,
    VALIDATION_RESPONSE_CONTEXT,
    UnsupportedBackendError,
    key_id,
    load_public_key,
    verify,
)
from tests.ml_dsa_support import generate_ml_dsa

MESSAGE = b"tamga ml-dsa-87"
VECTORS = json.loads(
    (Path(__file__).parent / "fixtures" / "ml_dsa" / "ml_dsa_vectors.json").read_text()
)


def test_the_context_strings_are_the_contract_ones() -> None:
    assert LICENSE_FILE_CONTEXT == b"tamga/license-file/v1"
    assert MACHINE_FILE_CONTEXT == b"tamga/machine-file/v1"
    assert OFFLINE_PROOF_CONTEXT == b"tamga/offline-proof/v3"
    assert VALIDATION_RESPONSE_CONTEXT == b"tamga/validation-response/v1"
    assert len(CONTEXTS) == 4


def test_the_encoding_constants_match_the_contract() -> None:
    assert SPKI_PREFIX.hex() == "30820a32300b060960864801650304031303820a2100"
    assert SPKI_LENGTH == 2614
    assert SIGNATURE_LENGTH == 4627


def test_a_fresh_key_round_trips_under_each_context() -> None:
    private, public = generate_ml_dsa()
    spki = public.spki_der()
    assert len(spki) == SPKI_LENGTH

    for context in CONTEXTS:
        signature = private.sign(MESSAGE, context=context)
        assert len(signature) == SIGNATURE_LENGTH
        assert verify(spki, MESSAGE, signature, context=context)
        for other in CONTEXTS - {context}:
            assert not verify(spki, MESSAGE, signature, context=other)


def test_a_signature_made_with_an_empty_context_never_verifies() -> None:
    private, public = generate_ml_dsa()
    signature = private.sign(MESSAGE, context=b"")

    for context in CONTEXTS:
        assert not verify(public.spki_der(), MESSAGE, signature, context=context)


def test_prepending_the_context_to_the_message_is_not_the_same_thing() -> None:
    """The library encodes the context per FIPS 204; emulating it by concatenation must fail."""
    private, public = generate_ml_dsa()
    signature = private.sign(LICENSE_FILE_CONTEXT + MESSAGE, context=b"")

    assert not verify(public.spki_der(), MESSAGE, signature, context=LICENSE_FILE_CONTEXT)


@pytest.mark.parametrize("context", [b"", b"tamga/license-file/v2", b"x" * 255])
def test_verify_refuses_an_unknown_context(context: bytes) -> None:
    private, public = generate_ml_dsa()

    with pytest.raises(ValueError, match="unknown ML-DSA-87 context"):
        verify(
            public.spki_der(),
            MESSAGE,
            private.sign_license_file(MESSAGE),
            context=context,
        )


def test_a_tampered_message_or_signature_does_not_verify() -> None:
    private, public = generate_ml_dsa()
    spki = public.spki_der()
    signature = private.sign_license_file(MESSAGE)

    assert not verify(spki, MESSAGE + b"x", signature, context=LICENSE_FILE_CONTEXT)
    assert not verify(spki, b"", signature, context=LICENSE_FILE_CONTEXT)
    broken = bytearray(signature)
    broken[100] ^= 0x01
    assert not verify(spki, MESSAGE, bytes(broken), context=LICENSE_FILE_CONTEXT)


@pytest.mark.parametrize("length", [0, 1, SIGNATURE_LENGTH - 1, SIGNATURE_LENGTH + 1, 96])
def test_a_signature_of_the_wrong_length_does_not_verify(length: int) -> None:
    private, public = generate_ml_dsa()
    signature = (private.sign_license_file(MESSAGE) * 2)[:length]

    assert not verify(public.spki_der(), MESSAGE, signature, context=LICENSE_FILE_CONTEXT)


def test_another_key_does_not_verify() -> None:
    private, _ = generate_ml_dsa()
    _, other = generate_ml_dsa()

    assert not verify(
        other.spki_der(), MESSAGE, private.sign_license_file(MESSAGE), context=LICENSE_FILE_CONTEXT
    )


def _spki(key: Any) -> bytes:
    spki: bytes = key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return spki


@pytest.mark.parametrize(
    "spki",
    [
        b"",
        SPKI_PREFIX,
        SPKI_PREFIX + b"\x00" * 2591,
        SPKI_PREFIX + b"\x00" * 2593,
        b"\x00" + SPKI_PREFIX[1:] + b"\x00" * 2592,
        _spki(MLDSA65PrivateKey.generate().public_key()),
        _spki(ec.generate_private_key(ec.SECP384R1()).public_key()),
        _spki(ed25519.Ed25519PrivateKey.generate().public_key()),
    ],
    ids=[
        "empty",
        "prefix-only",
        "short",
        "long",
        "wrong-prefix",
        "ml-dsa-65",
        "p-384",
        "ed25519",
    ],
)
def test_anything_but_an_ml_dsa_87_spki_is_refused(spki: bytes) -> None:
    with pytest.raises(ValueError):
        load_public_key(spki)
    private, _ = generate_ml_dsa()
    assert not verify(
        spki, MESSAGE, private.sign_license_file(MESSAGE), context=LICENSE_FILE_CONTEXT
    )


def test_a_pem_wrapped_key_is_refused() -> None:
    _, public = generate_ml_dsa()
    pem = public.key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )

    with pytest.raises(ValueError):
        load_public_key(pem)


def test_the_raw_key_is_the_last_2592_bytes_of_the_spki() -> None:
    _, public = generate_ml_dsa()

    assert public.spki_der()[len(SPKI_PREFIX) :] == public.key.public_bytes_raw()


def test_key_id_is_sha384_of_the_spki_der_truncated_to_eight_bytes() -> None:
    spki = base64.b64decode(VECTORS["key"]["public_key_spki_b64"])

    assert key_id(spki) == VECTORS["key"]["kid"] == hashlib.sha384(spki).digest()[:8].hex()
    # Not over the base64 text, and not over the raw key.
    assert key_id(VECTORS["key"]["public_key_spki_b64"].encode()) != VECTORS["key"]["kid"]
    assert key_id(spki[len(SPKI_PREFIX) :]) != VECTORS["key"]["kid"]


@pytest.fixture
def unsupported_backend(monkeypatch: pytest.MonkeyPatch) -> None:
    """A ``cryptography`` build that cannot load ML-DSA-87 keys (wheels before 48.0.0)."""
    from cryptography.exceptions import UnsupportedAlgorithm

    def unsupported(data: bytes) -> None:
        raise UnsupportedAlgorithm("no ML-DSA here")

    monkeypatch.setattr(ml_dsa.MLDSA87PublicKey, "from_public_bytes", unsupported)


@pytest.mark.usefixtures("unsupported_backend")
def test_an_unsupported_backend_is_its_own_error_not_a_value_error() -> None:
    _, public = generate_ml_dsa()

    with pytest.raises(UnsupportedBackendError, match="cryptography >= 48") as caught:
        load_public_key(public.spki_der())

    # A ValueError would be folded into "bad signature" / "unusable key" by every caller.
    assert not isinstance(caught.value, ValueError)


@pytest.mark.usefixtures("unsupported_backend")
def test_an_unsupported_backend_is_never_a_false_verdict() -> None:
    private, public = generate_ml_dsa()
    signature = private.sign(MESSAGE, context=LICENSE_FILE_CONTEXT)

    with pytest.raises(UnsupportedBackendError, match="cryptography >= 48"):
        verify(public.spki_der(), MESSAGE, signature, context=LICENSE_FILE_CONTEXT)


@pytest.mark.usefixtures("unsupported_backend")
def test_an_unsupported_backend_is_never_a_missing_key() -> None:
    from tamga.checkout.key_set import SigningKeySet
    from tamga.models.signing_key import SigningKey

    public_b64 = VECTORS["key"]["public_key_spki_b64"]
    key = SigningKey(kid=VECTORS["key"]["kid"], public_key=public_b64)

    with pytest.raises(UnsupportedBackendError):
        _ = key.public_key_bytes
    with pytest.raises(UnsupportedBackendError):
        _ = SigningKeySet([key]).usable_keys
