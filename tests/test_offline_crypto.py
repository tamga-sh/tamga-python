"""Primitives added for offline activation: the bundle context, AAD AES-GCM, the state key."""

from __future__ import annotations

import hashlib
import hmac

import pytest
from cryptography.exceptions import InvalidTag

from tamga.crypto import aes_gcm
from tamga.crypto.hkdf import OFFLINE_STATE_KEY_SALT, derive_offline_state_key
from tamga.crypto.ml_dsa import CONTEXTS, OFFLINE_BUNDLE_CONTEXT, verify
from tests.ml_dsa_support import generate_ml_dsa


def _hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """RFC 5869 written out with hmac, independent of the cryptography HKDF class."""
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    block, out = b"", b""
    counter = 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def test_the_bundle_context_is_the_contract_string_and_is_one_of_the_contexts() -> None:
    assert OFFLINE_BUNDLE_CONTEXT == b"tamga/offline-bundle/v1"
    assert OFFLINE_BUNDLE_CONTEXT in CONTEXTS
    assert len(CONTEXTS) == 5


def test_a_bundle_signature_does_not_verify_under_another_context_and_back() -> None:
    private, public = generate_ml_dsa()
    spki = public.spki_der()
    signature = private.sign(b"enc", context=OFFLINE_BUNDLE_CONTEXT)

    assert verify(spki, b"enc", signature, context=OFFLINE_BUNDLE_CONTEXT)
    for other in CONTEXTS - {OFFLINE_BUNDLE_CONTEXT}:
        assert not verify(spki, b"enc", signature, context=other)
        other_signature = private.sign(b"enc", context=other)
        assert not verify(spki, b"enc", other_signature, context=OFFLINE_BUNDLE_CONTEXT)


def test_the_state_key_salt_is_the_contract_one() -> None:
    assert OFFLINE_STATE_KEY_SALT == b"tamga:offline-state-v1"


def test_the_state_key_matches_an_independent_rfc_5869_derivation() -> None:
    key = derive_offline_state_key("lk", "acct", "prod", "fp")

    assert key == _hkdf_sha256(b"lk", b"tamga:offline-state-v1", b"acct\x00prod\x00fp")
    assert len(key) == 32


def test_the_state_key_is_a_known_answer() -> None:
    key = derive_offline_state_key(
        "TAMGA-VECTOR-KEY-0001",
        "01936f3e-0000-7000-8000-00000000a001",
        "01936f3e-0000-7000-8000-00000000d001",
        "f" * 64,
    )

    assert (
        key.hex()
        == _hkdf_sha256(
            b"TAMGA-VECTOR-KEY-0001",
            b"tamga:offline-state-v1",
            b"01936f3e-0000-7000-8000-00000000a001\x0001936f3e-0000-7000-8000-00000000d001\x00"
            + b"f" * 64,
        ).hex()
    )


@pytest.mark.parametrize(
    "args",
    [
        ("lk2", "acct", "prod", "fp"),
        ("lk", "acct2", "prod", "fp"),
        ("lk", "acct", "prod2", "fp"),
        ("lk", "acct", "prod", "fp2"),
        ("lk", "acct\x00prod", "", "fp"),
    ],
)
def test_every_input_of_the_state_key_changes_it(args: tuple[str, str, str, str]) -> None:
    assert derive_offline_state_key(*args) != derive_offline_state_key("lk", "acct", "prod", "fp")


def test_the_separator_keeps_adjacent_inputs_apart() -> None:
    assert derive_offline_state_key("lk", "ab", "c", "fp") != derive_offline_state_key(
        "lk", "a", "bc", "fp"
    )


def test_aes_gcm_round_trips_with_associated_data() -> None:
    key, nonce = bytes(range(32)), bytes(range(12))

    sealed = aes_gcm.encrypt(key, nonce, b"plain", aad=b"context")

    assert len(sealed) == len(b"plain") + 16
    assert aes_gcm.decrypt(key, nonce, sealed, aad=b"context") == b"plain"


def test_aes_gcm_with_associated_data_rejects_another_context_or_none() -> None:
    key, nonce = bytes(range(32)), bytes(range(12))
    sealed = aes_gcm.encrypt(key, nonce, b"plain", aad=b"context")

    with pytest.raises(InvalidTag):
        aes_gcm.decrypt(key, nonce, sealed, aad=b"other")
    with pytest.raises(InvalidTag):
        aes_gcm.decrypt(key, nonce, sealed)


def test_aes_gcm_decrypt_without_aad_is_unchanged() -> None:
    key, nonce = bytes(range(32)), bytes(range(12))
    sealed = aes_gcm.encrypt(key, nonce, b"plain")

    assert aes_gcm.decrypt(key, nonce, sealed) == b"plain"
