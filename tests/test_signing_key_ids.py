"""``key_id`` known-answer tests, and the ``SigningKey``/``SigningKeySet`` models.

⚠️ Crypto-bearing — changes here require a mandatory security-reviewer pass.

The vectors in ``tests/fixtures/signing_keys/signing-key-ids.json`` were produced by an
independent SHA-256 implementation, not by this SDK; see that directory's README.

The twelve ``kid`` values in ``tests/fixtures/machine_files/manifest.json`` (the
server-regenerated set) come from the server's own ``check_out_machine`` path. Per scheme
group the ``kid`` is ``key_id(<that account's Ed25519 public key>)`` whatever scheme signed
the file, so for the Ed25519 group it reproduces from the manifest's ``public_key_b64`` (a
known-answer pair for the **hash rule**), and for the RSA and ECDSA groups it names an Ed25519
key that is *not* the signing key in the manifest. See
``test_key_id_reproduces_every_machine_file_fixture_kid``.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from tamga.checkout.key_set import SigningKeySet
from tamga.crypto.ed25519 import UNBACKFILLED_ACCOUNT_KEY_ID, key_id
from tamga.models.signing_key import (
    ACTIVE_STATUS,
    ED25519_ALGORITHM,
    RETIRED_STATUS,
    SigningKey,
)

VECTOR_FILE = Path(__file__).parent / "fixtures" / "signing_keys" / "signing-key-ids.json"
VECTORS: dict[str, Any] = json.loads(VECTOR_FILE.read_text(encoding="utf-8"))

MACHINE_FILE_MANIFEST: dict[str, dict[str, Any]] = json.loads(
    (Path(__file__).parent / "fixtures" / "machine_files" / "manifest.json").read_text(
        encoding="utf-8"
    )
)

VALID_KEY_A = base64.b64encode(bytes(range(32))).decode("ascii")
VALID_KEY_B = base64.b64encode(bytes(range(0x20, 0x40))).decode("ascii")


@pytest.mark.parametrize("vector", VECTORS["vectors"], ids=lambda v: str(v["name"]))
def test_key_id_reproduces_every_independent_vector(vector: dict[str, Any]) -> None:
    assert key_id(vector["publicKey"]) == vector["kid"]


def test_key_id_hashes_the_base64_string_not_the_decoded_bytes() -> None:
    """The trap this whole fixture exists for.

    The positive assertion alone does not catch it in isolation, so both sides are
    pinned: the correct id must be produced, and the id an implementation that decoded
    first would produce must not be. The third assertion establishes that the "wrong"
    constant really is the decode-first answer, so the second one is not vacuous.
    """
    negative = VECTORS["negative"]
    public_key = negative["publicKey"]

    assert key_id(public_key) == negative["correctKid"]
    assert key_id(public_key) != negative["wrongKidIfDecodedFirst"]
    assert (
        hashlib.sha256(base64.b64decode(public_key)).digest()[:8].hex()
        == negative["wrongKidIfDecodedFirst"]
    )


@pytest.mark.parametrize("name", sorted(MACHINE_FILE_MANIFEST))
def test_key_id_reproduces_every_machine_file_fixture_kid(name: str) -> None:
    """What the server's ``kid`` claim names, on its own output.

    ``check_out_machine.rs`` selects the *signing* key by the license's scheme, but derives
    the ``kid`` from ``account.ed25519_public_key`` **unconditionally**. So:

    - an Ed25519-signed file's ``kid`` is the hash of its own signing key — a known-answer
      pair for the hash rule (``lowercase_hex(SHA-256(public-key string)[0..8])``);
    - an RSA- or ECDSA-signed file's ``kid`` names the account's Ed25519 key, which had no
      part in the signature and is not in the manifest — so it must **not** equal the hash of
      the signing key (DER / a 65-byte point). That is exactly why
      ``MachineFile.verify_with_key_set`` refuses every scheme but Ed25519 rather than looking
      the ``kid`` up and reporting an authentic RSA file as forged.
    """
    entry = MACHINE_FILE_MANIFEST[name]
    if entry["scheme"] == "Ed25519Sign":
        assert key_id(entry["public_key_b64"]) == entry["kid"]
    else:
        assert key_id(entry["public_key_b64"]) != entry["kid"]


def test_each_machine_file_fixture_scheme_group_is_one_account_with_one_kid() -> None:
    """Within a scheme group every file names the same ``kid`` (one account, one Ed25519 key).

    The four groups are four separate generated accounts, hence four ``kid`` values. A change
    that made one group's files disagree would mean a different account or a regenerated set
    copied over only in part: the set must be replaced as a whole.
    """
    kids: dict[str, set[str]] = {}
    for entry in MACHINE_FILE_MANIFEST.values():
        kids.setdefault(entry["scheme"], set()).add(entry["kid"])

    assert len(kids) == 4
    assert all(len(group) == 1 for group in kids.values())
    assert len({next(iter(group)) for group in kids.values()}) == 4


def test_key_id_is_sixteen_lowercase_hex_characters() -> None:
    """Eight *bytes* of digest, not eight characters — the other half of the trap."""
    computed = key_id(VALID_KEY_A)
    assert len(computed) == 16
    assert computed == computed.lower()
    assert all(character in "0123456789abcdef" for character in computed)


def test_unbackfilled_account_constant_is_the_empty_key_id() -> None:
    assert key_id("") == UNBACKFILLED_ACCOUNT_KEY_ID
    assert hashlib.sha256(b"").digest()[:8].hex() == UNBACKFILLED_ACCOUNT_KEY_ID


def test_key_id_is_sensitive_to_the_exact_published_string() -> None:
    """Normalizing a published key changes its id, so the published form is kept verbatim."""
    assert key_id(VALID_KEY_A) != key_id(VALID_KEY_A.rstrip("="))
    assert key_id(VALID_KEY_A) != key_id(f" {VALID_KEY_A}")


class TestSigningKey:
    def test_ed25519_factory_derives_the_kid(self) -> None:
        key = SigningKey.ed25519(VALID_KEY_A)
        assert key.kid == key_id(VALID_KEY_A)
        assert key.algorithm == ED25519_ALGORITHM
        assert key.status == ACTIVE_STATUS
        assert key.kid_is_self_consistent

    def test_public_key_bytes_decodes_the_raw_key(self) -> None:
        assert SigningKey.ed25519(VALID_KEY_A).public_key_bytes == bytes(range(32))

    @pytest.mark.parametrize(
        "public_key",
        [
            pytest.param("", id="empty"),
            pytest.param("not base64!!", id="not_base64"),
            pytest.param(base64.b64encode(b"short").decode("ascii"), id="too_short"),
            pytest.param(base64.b64encode(bytes(64)).decode("ascii"), id="too_long"),
        ],
    )
    def test_public_key_bytes_is_none_for_anything_unusable(self, public_key: str) -> None:
        assert SigningKey(kid="x", public_key=public_key).public_key_bytes is None

    def test_kid_is_self_consistent_detects_a_mislabelled_key(self) -> None:
        mislabelled = SigningKey(kid="0000000000000000", public_key=VALID_KEY_A)
        assert not mislabelled.kid_is_self_consistent
        assert mislabelled.computed_kid == key_id(VALID_KEY_A)

    def test_is_retired_and_is_ed25519_are_case_insensitive(self) -> None:
        assert SigningKey(kid="x", public_key=VALID_KEY_A, status="RETIRED").is_retired
        assert not SigningKey.ed25519(VALID_KEY_A).is_retired
        assert SigningKey(kid="x", public_key=VALID_KEY_A, algorithm="ED25519").is_ed25519
        assert not SigningKey(kid="x", public_key=VALID_KEY_A, algorithm="rsa2048").is_ed25519


class TestSigningKeySet:
    def test_from_public_keys_derives_every_kid(self) -> None:
        key_set = SigningKeySet.from_public_keys([VALID_KEY_A, VALID_KEY_B])
        assert key_set.kids == (key_id(VALID_KEY_A), key_id(VALID_KEY_B))
        assert len(key_set) == 2

    def test_from_public_keys_is_strict_about_a_typo(self) -> None:
        """A key pinned by hand must fail at startup, not report every genuine file
        as signed by an unknown key."""
        with pytest.raises(ValueError, match="index 1"):
            SigningKeySet.from_public_keys([VALID_KEY_A, "definitely-not-a-key"])

    def test_constructor_is_lenient_so_one_bad_row_strands_nothing(self) -> None:
        """The opposite policy, for the server's whole key history."""
        key_set = SigningKeySet(
            [
                SigningKey.ed25519(VALID_KEY_A),
                SigningKey(kid="future", public_key=VALID_KEY_B, algorithm="rsa2048"),
                SigningKey(kid="broken", public_key="not base64!!"),
            ]
        )
        assert len(key_set) == 3
        assert [key.kid for key in key_set.usable_keys] == [key_id(VALID_KEY_A)]

    def test_find_matches_the_published_id(self) -> None:
        key_set = SigningKeySet.from_public_keys([VALID_KEY_A])
        assert key_set.find(key_id(VALID_KEY_A)) is not None
        assert key_set.find("0000000000000000") is None

    def test_find_also_matches_a_mislabelled_keys_computed_id(self) -> None:
        """So a server that ever mislabelled a key cannot make a genuine file look forged."""
        key_set = SigningKeySet([SigningKey(kid="0000000000000000", public_key=VALID_KEY_A)])
        assert key_set.find(key_id(VALID_KEY_A)) is not None
        assert key_set.find("0000000000000000") is not None

    def test_inconsistent_keys_reports_the_mismatch(self) -> None:
        good = SigningKey.ed25519(VALID_KEY_A)
        bad = SigningKey(kid="0000000000000000", public_key=VALID_KEY_B)
        assert SigningKeySet([good, bad]).inconsistent_keys == (bad,)
        assert SigningKeySet([good]).inconsistent_keys == ()

    def test_repr_shows_ids_and_no_key_material(self) -> None:
        key_set = SigningKeySet.from_public_keys([VALID_KEY_A])
        assert key_id(VALID_KEY_A) in repr(key_set)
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
        """The normal state of an account that has never rotated."""
        assert len(SigningKeySet()) == 0
        assert SigningKeySet().usable_keys == ()

    def test_retired_keys_are_kept_and_usable(self) -> None:
        """The entire point: a retired key must still verify files signed before rotation."""
        retired = SigningKey.ed25519(VALID_KEY_A, status=RETIRED_STATUS)
        key_set = SigningKeySet([retired])
        assert retired.is_retired
        assert key_set.usable_keys == (retired,)
