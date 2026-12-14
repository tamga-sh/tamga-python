"""The sealed state record and the in-memory backend."""

from __future__ import annotations

import json
from dataclasses import replace
from typing import Any

import pytest

from tamga.crypto import aes_gcm
from tamga.crypto.hkdf import derive_offline_state_key
from tamga.offline.errors import StateTampered
from tamga.offline.request import RequestKind
from tamga.offline.state import (
    MAX_RECEIPTS,
    MAX_TOMBSTONES,
    NONCE_LENGTH,
    STATE_AAD,
    Installed,
    MemoryStateBackend,
    Pending,
    Receipt,
    Sealer,
    StateRecord,
)

ACCOUNT = "01936f3e-0000-7000-8000-00000000a001"
PRODUCT = "01936f3e-0000-7000-8000-00000000d001"


def sealer(license_key: str = "LK", fingerprint: str = "fp") -> Sealer:
    return Sealer(license_key, ACCOUNT, PRODUCT, fingerprint)


def full_record() -> StateRecord:
    return StateRecord(
        pending=Pending(
            kind=RequestKind.RENEW,
            nonce="n" * 43,
            digest="d" * 64,
            text="tor1.x",
            created=10,
            license_id="l",
            machine_id="m",
        ),
        receipts=(
            Receipt(
                jti="j1",
                nonce="n",
                digest="d",
                text="tor1.y",
                created=5,
                license_id="l",
                machine_id="m",
            ),
        ),
        installed=Installed(
            bundle="BUNDLE", jti="j2", iat=1, exp=None, license_id="l", machine_id="m"
        ),
        high_water=1_796_000_000,
        tombstones=("j0",),
        writes=3,
    )


def seal_plain(plaintext: bytes, key: bytes | None = None) -> bytes:
    use = key or derive_offline_state_key("LK", ACCOUNT, PRODUCT, "fp")
    nonce = bytes(range(NONCE_LENGTH))
    return nonce + aes_gcm.encrypt(use, nonce, plaintext, aad=STATE_AAD)


def test_a_record_round_trips() -> None:
    for record in (StateRecord(), full_record()):
        assert sealer().open(sealer().seal(record)) == record


def test_every_write_uses_a_fresh_nonce_and_differs() -> None:
    first, second = sealer().seal(full_record()), sealer().seal(full_record())

    assert first[:NONCE_LENGTH] != second[:NONCE_LENGTH]
    assert first != second


def test_flipping_any_one_byte_is_tamper_evident() -> None:
    sealed = sealer().seal(full_record())

    for index in range(len(sealed)):
        broken = bytearray(sealed)
        broken[index] ^= 1
        with pytest.raises(StateTampered):
            sealer().open(bytes(broken))


@pytest.mark.parametrize(
    "other",
    [
        sealer("LK2"),
        sealer(fingerprint="fp2"),
        Sealer("LK", "x" + ACCOUNT, PRODUCT, "fp"),
        Sealer("LK", ACCOUNT, "x" + PRODUCT, "fp"),
    ],
)
def test_a_record_does_not_open_under_another_identity(other: Sealer) -> None:
    with pytest.raises(StateTampered):
        other.open(sealer().seal(full_record()))


@pytest.mark.parametrize("blob", [b"", b"\x00" * 27, b"\x07" * 100])
def test_truncated_and_foreign_bytes_are_tampered(blob: bytes) -> None:
    with pytest.raises(StateTampered):
        sealer().open(blob)


def test_the_associated_data_binds_the_record_to_this_use() -> None:
    key = derive_offline_state_key("LK", ACCOUNT, PRODUCT, "fp")
    plaintext = json.dumps(_plain(StateRecord())).encode()
    nonce = bytes(NONCE_LENGTH)
    without_aad = nonce + aes_gcm.encrypt(key, nonce, plaintext)

    with pytest.raises(StateTampered):
        sealer().open(without_aad)
    assert sealer().open(seal_plain(plaintext)) == StateRecord()


def _plain(record: StateRecord) -> dict[str, Any]:
    opened = json.loads(_decrypt(sealer().seal(record)))
    assert isinstance(opened, dict)
    return opened


def _decrypt(blob: bytes) -> bytes:
    key = derive_offline_state_key("LK", ACCOUNT, PRODUCT, "fp")
    return aes_gcm.decrypt(key, blob[:NONCE_LENGTH], blob[NONCE_LENGTH:], aad=STATE_AAD)


def test_the_plaintext_layout_has_the_required_members() -> None:
    plain = _plain(full_record())

    assert plain["v"] == 1
    assert set(plain) == {
        "v",
        "pending",
        "receipts",
        "installed",
        "high_water",
        "tombstones",
        "writes",
    }
    assert set(plain["pending"]) >= {"kind", "nonce", "digest", "created", "text"}
    assert set(plain["installed"]) >= {"bundle", "jti", "iat", "exp", "license_id", "machine_id"}
    assert plain["high_water"] == 1_796_000_000
    assert plain["tombstones"] == ["j0"]


@pytest.mark.parametrize(
    "mutate",
    [
        lambda p: p.update(v=2),
        lambda p: p.update(v=True),
        lambda p: p.update(extra=1),
        lambda p: p.pop("writes"),
        lambda p: p.update(high_water="1"),
        lambda p: p.update(high_water=True),
        lambda p: p.update(tombstones="j"),
        lambda p: p.update(tombstones=[1]),
        lambda p: p.update(tombstones=[f"j{i}" for i in range(MAX_TOMBSTONES + 1)]),
        lambda p: p.update(receipts={}),
        lambda p: p.update(receipts=[p["receipts"][0]] * (MAX_RECEIPTS + 1)),
        lambda p: p["receipts"][0].update(extra=1),
        lambda p: p["receipts"][0].pop("jti"),
        lambda p: p["pending"].update(kind="deactivate"),
        lambda p: p["pending"].update(kind="other"),
        lambda p: p["pending"].update(created="1"),
        lambda p: p["pending"].update(extra=1),
        lambda p: p["installed"].update(iat=None),
        lambda p: p["installed"].update(bundle=5),
        lambda p: p.update(pending=[]),
    ],
)
def test_a_sealed_record_of_the_wrong_shape_is_tampered(mutate: Any) -> None:
    plain = _plain(full_record())
    mutate(plain)

    with pytest.raises(StateTampered):
        sealer().open(seal_plain(json.dumps(plain).encode()))


@pytest.mark.parametrize(
    "plaintext",
    [b"not json", b"[]", b'{"v":1,"v":1}', b"\xff\xfe", b"[" * 100000],
    ids=["text", "array", "duplicate-key", "not-utf8", "deeply-nested"],
)
def test_a_sealed_non_record_is_tampered(plaintext: bytes) -> None:
    with pytest.raises(StateTampered):
        sealer().open(seal_plain(plaintext))


def test_tombstones_keep_the_newest_sixteen_without_duplicates() -> None:
    record = StateRecord()
    for index in range(20):
        record = record.with_tombstone(f"j{index}")
    record = record.with_tombstone("j19")

    assert len(record.tombstones) == MAX_TOMBSTONES
    assert record.tombstones[0] == "j4"
    assert record.tombstones[-1] == "j19"


def test_the_installed_bundle_and_request_texts_are_not_printed() -> None:
    record = full_record()
    shown = repr(record) + repr(record.installed) + repr(record.pending)

    assert "BUNDLE" not in shown
    assert "tor1" not in shown
    assert "LK" not in repr(sealer())


def test_the_memory_backend_stores_and_returns_bytes() -> None:
    backend = MemoryStateBackend()

    assert backend.load() is None
    backend.store(b"a")
    assert backend.load() == b"a"
    backend.store(bytearray(b"bc"))  # type: ignore[arg-type]
    assert backend.load() == b"bc"


def test_replace_keeps_the_record_immutable() -> None:
    record = StateRecord()

    changed = replace(record, writes=1)

    assert record.writes == 0
    assert changed.writes == 1


# --- R2-PSEC-4: the derived sealing key cannot be serialised ---------------------------------


def test_a_sealer_cannot_be_pickled_or_copied() -> None:
    import copy
    import pickle

    from tamga.offline.state import Sealer

    sealer = Sealer("key", "a" * 8, "b" * 8, "fingerprint")

    with pytest.raises(TypeError):
        pickle.dumps(sealer)
    with pytest.raises(TypeError):
        copy.deepcopy(sealer)
