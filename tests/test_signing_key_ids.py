"""``key_id`` known-answer tests, and the ``SigningKey``/``SigningKeySet`` models.

⚠️ Crypto-bearing — changes here require a mandatory security-reviewer pass.

The rule (``docs/sdk.md`` "Cryptography policy"): ``kid`` is the first 8 bytes of SHA-384 over the
public key's **SPKI DER** (the decoded bytes, not the base64 text), as 16 lower-case hex
characters. The known answers are the vendored server vectors under ``tests/fixtures/ml_dsa/``
plus digests computed here with ``hashlib``, never by the SDK's own ``key_id``.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from tamga.checkout.key_set import SigningKeySet
from tamga.crypto.ml_dsa import key_id
from tamga.models.signing_key import (
    ACTIVE_STATUS,
    ML_DSA_87_ALGORITHM,
    RETIRED_STATUS,
    SigningKey,
)
from tests.ml_dsa_support import generate_ml_dsa

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "ml_dsa"
VECTORS: dict[str, Any] = json.loads((FIXTURE_DIR / "ml_dsa_vectors.json").read_text())
PROOF_VECTORS: dict[str, Any] = json.loads((FIXTURE_DIR / "offline-proof-v3.json").read_text())
SIG_VECTORS: dict[str, Any] = json.loads((FIXTURE_DIR / "response-signature.json").read_text())

VALID_KEY_A = VECTORS["key"]["public_key_spki_b64"]
VALID_KEY_B = VECTORS["other_public_key_spki_b64"]


def _expected_kid(public_key_b64: str) -> str:
    return hashlib.sha384(base64.b64decode(public_key_b64)).digest()[:8].hex()


def test_key_id_reproduces_the_server_vector() -> None:
    assert key_id(base64.b64decode(VALID_KEY_A)) == VECTORS["key"]["kid"] == "b3ff80b967190625"


@pytest.mark.parametrize(
    ("public_key", "kid"),
    [
        (VECTORS["key"]["public_key_spki_b64"], VECTORS["key"]["kid"]),
        (PROOF_VECTORS["public_key_b64"], PROOF_VECTORS["kid"]),
        (SIG_VECTORS["public_key_b64"], SIG_VECTORS["kid"]),
        (VECTORS["other_public_key_spki_b64"], "471d77fc4bb7bb64"),
    ],
)
def test_key_id_reproduces_every_independent_known_answer(public_key: str, kid: str) -> None:
    assert key_id(base64.b64decode(public_key)) == kid
    assert _expected_kid(public_key) == kid


def test_key_id_hashes_the_der_bytes_not_the_base64_text_and_not_with_sha256() -> None:
    """The traps: hashing the published string, or using the old SHA-256 rule.

    Both wrong answers are computed here, so asserting they differ is not vacuous.
    """
    der = base64.b64decode(VALID_KEY_A)
    correct = key_id(der)

    assert correct == hashlib.sha384(der).digest()[:8].hex()
    assert correct != hashlib.sha384(VALID_KEY_A.encode()).digest()[:8].hex()
    assert correct != hashlib.sha256(der).digest()[:8].hex()
    assert correct != hashlib.sha256(VALID_KEY_A.encode()).digest()[:8].hex()


def test_key_id_is_sixteen_lowercase_hex_characters() -> None:
    computed = key_id(base64.b64decode(VALID_KEY_A))
    assert len(computed) == 16
    assert computed == computed.lower()
    assert all(character in "0123456789abcdef" for character in computed)


class TestSigningKey:
    def test_ml_dsa_87_factory_derives_the_kid(self) -> None:
        key = SigningKey.ml_dsa_87(VALID_KEY_A)
        assert key.kid == VECTORS["key"]["kid"]
        assert key.algorithm == ML_DSA_87_ALGORITHM
        assert key.status == ACTIVE_STATUS
        assert key.kid_is_self_consistent

    def test_public_key_bytes_decodes_the_spki(self) -> None:
        decoded = SigningKey.ml_dsa_87(VALID_KEY_A).public_key_bytes
        assert decoded == base64.b64decode(VALID_KEY_A)
        assert decoded is not None
        assert len(decoded) == 2614

    @pytest.mark.parametrize(
        "public_key",
        [
            pytest.param("", id="empty"),
            pytest.param("not base64!!", id="not_base64"),
            pytest.param(base64.b64encode(b"short").decode("ascii"), id="too_short"),
            pytest.param(base64.b64encode(bytes(2614)).decode("ascii"), id="not_a_key"),
            pytest.param(base64.b64encode(bytes(32)).decode("ascii"), id="raw_ed25519_size"),
        ],
    )
    def test_public_key_bytes_is_none_for_anything_unusable(self, public_key: str) -> None:
        key = SigningKey(kid="x", public_key=public_key)
        assert key.public_key_bytes is None
        assert key.computed_kid is None
        assert not key.kid_is_self_consistent

    def test_a_key_of_another_algorithm_is_unusable(self) -> None:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec

        for curve in (ec.SECP256R1(), ec.SECP384R1(), ec.SECP521R1()):
            der = (
                ec.generate_private_key(curve)
                .public_key()
                .public_bytes(
                    serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
                )
            )
            published = base64.b64encode(der).decode("ascii")
            assert SigningKey(kid="x", public_key=published).public_key_bytes is None

    def test_kid_is_self_consistent_detects_a_mislabelled_key(self) -> None:
        mislabelled = SigningKey(kid="0000000000000000", public_key=VALID_KEY_A)
        assert not mislabelled.kid_is_self_consistent
        assert mislabelled.computed_kid == VECTORS["key"]["kid"]

    def test_is_retired_and_is_ml_dsa_87_are_case_insensitive(self) -> None:
        assert SigningKey(kid="x", public_key=VALID_KEY_A, status="RETIRED").is_retired
        assert not SigningKey.ml_dsa_87(VALID_KEY_A).is_retired
        assert SigningKey(kid="x", public_key=VALID_KEY_A, algorithm="ML_DSA_87").is_ml_dsa_87
        for other in ("ed25519", "rsa2048", "ecdsa_p256", "ecdsa_p384", "ml_dsa_65"):
            assert not SigningKey(kid="x", public_key=VALID_KEY_A, algorithm=other).is_ml_dsa_87


class TestSigningKeySet:
    def test_from_public_keys_derives_every_kid(self) -> None:
        key_set = SigningKeySet.from_public_keys([VALID_KEY_A, VALID_KEY_B])
        assert key_set.kids == (VECTORS["key"]["kid"], "471d77fc4bb7bb64")
        assert len(key_set) == 2

    def test_from_public_keys_is_strict_about_a_typo(self) -> None:
        """A key pinned by hand must fail at startup, not report every genuine file
        as signed by an unknown key."""
        with pytest.raises(ValueError, match="index 1"):
            SigningKeySet.from_public_keys([VALID_KEY_A, "definitely-not-a-key"])

    @pytest.mark.parametrize(
        "curve_name",
        ["ed25519", "secp256r1", "secp384r1", "secp521r1", "rsa", "ml-dsa-65"],
        ids=str,
    )
    def test_from_public_keys_refuses_a_key_that_is_not_ml_dsa_87(self, curve_name: str) -> None:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, rsa

        curves = {"secp256r1": ec.SECP256R1(), "secp384r1": ec.SECP384R1()}
        private: Any
        if curve_name == "ed25519":
            private = ed25519.Ed25519PrivateKey.generate()
        elif curve_name == "rsa":
            private = rsa.generate_private_key(65537, 2048)
        elif curve_name == "ml-dsa-65":
            private = mldsa.MLDSA65PrivateKey.generate()
        else:
            private = ec.generate_private_key(curves.get(curve_name, ec.SECP521R1()))
        der = private.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )

        with pytest.raises(ValueError, match="index 0"):
            SigningKeySet.from_public_keys([base64.b64encode(der).decode("ascii")])

    def test_constructor_is_lenient_so_one_bad_row_strands_nothing(self) -> None:
        """The opposite policy, for the server's whole key history."""
        key_set = SigningKeySet(
            [
                SigningKey.ml_dsa_87(VALID_KEY_A),
                SigningKey(kid="future", public_key=VALID_KEY_B, algorithm="rsa2048"),
                SigningKey(kid="broken", public_key="not base64!!"),
            ]
        )
        assert len(key_set) == 3
        assert [key.kid for key in key_set.usable_keys] == [VECTORS["key"]["kid"]]

    def test_find_matches_the_published_id(self) -> None:
        key_set = SigningKeySet.from_public_keys([VALID_KEY_A])
        assert key_set.find(VECTORS["key"]["kid"]) is not None
        assert key_set.find("0000000000000000") is None
        assert key_set.find("") is None

    def test_find_also_matches_a_mislabelled_keys_computed_id(self) -> None:
        """So a server that ever mislabelled a key cannot make a genuine file look forged."""
        key_set = SigningKeySet([SigningKey(kid="0000000000000000", public_key=VALID_KEY_A)])
        assert key_set.find(VECTORS["key"]["kid"]) is not None
        assert key_set.find("0000000000000000") is not None

    def test_inconsistent_keys_reports_the_mismatch(self) -> None:
        good = SigningKey.ml_dsa_87(VALID_KEY_A)
        bad = SigningKey(kid="0000000000000000", public_key=VALID_KEY_B)
        assert SigningKeySet([good, bad]).inconsistent_keys == (bad,)
        assert SigningKeySet([good]).inconsistent_keys == ()

    def test_repr_shows_ids_and_no_key_material(self) -> None:
        key_set = SigningKeySet.from_public_keys([VALID_KEY_A])
        assert VECTORS["key"]["kid"] in repr(key_set)
        assert VALID_KEY_A not in repr(key_set)

    def test_set_equality_and_iteration(self) -> None:
        first = SigningKeySet.from_public_keys([VALID_KEY_A])
        assert first == SigningKeySet.from_public_keys([VALID_KEY_A])
        assert first != SigningKeySet.from_public_keys([VALID_KEY_B])
        assert first != "not a key set"
        assert hash(first) == hash(SigningKeySet.from_public_keys([VALID_KEY_A]))
        assert [key.kid for key in first] == list(first.kids)
        assert first.keys == tuple(first)

    def test_an_empty_set_is_representable(self) -> None:
        """The state of a client that has not fetched or pinned anything yet."""
        assert len(SigningKeySet()) == 0
        assert SigningKeySet().usable_keys == ()

    def test_retired_keys_are_kept_and_usable(self) -> None:
        """The entire point: a retired key must still verify files signed before rotation."""
        retired = SigningKey.ml_dsa_87(VALID_KEY_A, status=RETIRED_STATUS)
        key_set = SigningKeySet([retired])
        assert retired.is_retired
        assert key_set.usable_keys == (retired,)

    def test_a_fresh_key_round_trips_through_the_published_form(self) -> None:
        _, public = generate_ml_dsa()
        key = public.signing_key()
        assert key.kid == public.kid()
        assert key.public_key_bytes == public.spki_der()
