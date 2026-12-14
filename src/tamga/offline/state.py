"""The sealed local state of an offline activation.

One record per (account, product): the pending request, the installed bundle, the
deactivation receipts, the trusted-time high-water mark and the tombstones of bundles that
were handed back. It is sealed with AES-256-GCM under a key derived from the licence key and
the machine fingerprint (:func:`tamga.crypto.hkdf.derive_offline_state_key`), with a fresh
12-byte nonce per write and the associated data ``tamga-offline-state/v1``.

The plaintext layout is this SDK's own and not a cross-SDK format. Sealing makes the record
tamper-evident to anybody without the licence key and fingerprint; it does **not** stop the
licence holder, who has both, nor someone who restores an older copy of the whole file (see
the README's residual risks).
"""

from __future__ import annotations

import contextlib
import json
import secrets
import threading
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from typing import Any, NoReturn, Protocol

from cryptography.exceptions import InvalidTag

from tamga._strict_json import loads_strict
from tamga.crypto import aes_gcm
from tamga.crypto.hkdf import derive_offline_state_key
from tamga.offline.errors import StateTampered
from tamga.offline.request import RequestKind

STATE_AAD = b"tamga-offline-state/v1"
NONCE_LENGTH = 12
TAG_LENGTH = 16
MAX_TOMBSTONES = 16
"""How many handed-back bundle ids are remembered."""
MAX_RECEIPTS = 16
"""How many deactivation receipts may wait to be carried to the page."""
RECORD_VERSION = 1


class StateBackend(Protocol):
    """Where the sealed record lives.

    The record is opaque bytes: a backend never sees plaintext and needs no format
    knowledge. Implement it to keep the record in an OS keychain or a secrets store (a
    keychain also narrows the "restored an older state file" residual risk).

    ``store`` must be atomic: after a crash ``load`` returns the old record or the new one,
    never a mixture. Calls on one activator are serialised. A backend that more than one
    activator or process can reach also provides ``lock()``, a context manager that holds an
    exclusive lock across its body (the activator calls it around every read-modify-write, so
    no write is lost); a backend without one is only safe for a single activator.

    A backend signals "something is stored but it cannot be a record" (far too large, not a
    regular file, a symbolic link) by raising :class:`~tamga.offline.errors.StateTampered`,
    which an ``activate`` request recovers from. Any other failure should be an ``OSError``
    (reported as :class:`~tamga.offline.errors.StateBackendError`).
    """

    def load(self) -> bytes | None:
        """The stored record, or ``None`` when nothing was stored yet."""
        ...

    def store(self, data: bytes) -> None:
        """Replace the stored record."""
        ...


class MemoryStateBackend:
    """An in-memory backend for tests and examples.

    A real application loses its trusted-time mark with the process; use
    :class:`~tamga.offline.FileStateBackend` or a keychain backend. Safe for concurrent use,
    including between several activators (``lock()`` is its own mutex).
    """

    def __init__(self) -> None:
        """Create an empty backend."""
        self._lock = threading.Lock()
        self._exclusive = threading.RLock()
        self._data: bytes | None = None

    @contextlib.contextmanager
    def lock(self) -> Iterator[None]:
        """Hold the backend's own mutex across a read-modify-write."""
        with self._exclusive:
            yield

    def load(self) -> bytes | None:
        """The bytes last stored, or ``None``."""
        with self._lock:
            return self._data

    def store(self, data: bytes) -> None:
        """Replace the stored bytes."""
        with self._lock:
            self._data = bytes(data)


@dataclass(frozen=True)
class Pending:
    """An activation or renewal request waiting for its bundle.

    ``text`` is the full request text, so a request lost on its way to the page can be shown
    again instead of minting a new one.
    """

    kind: RequestKind
    nonce: str
    digest: str
    text: str = field(repr=False)
    created: int
    license_id: str | None
    machine_id: str | None


@dataclass(frozen=True)
class Receipt:
    """A deactivation request that still has to reach the server, keyed by the bundle's jti."""

    jti: str
    nonce: str
    digest: str
    text: str = field(repr=False)
    created: int
    license_id: str
    machine_id: str


@dataclass(frozen=True)
class Installed:
    """The bundle in force, kept as its signed text so every start verifies it again."""

    bundle: str = field(repr=False)
    jti: str
    iat: int
    exp: int | None
    license_id: str
    machine_id: str


@dataclass(frozen=True)
class StateRecord:
    """The decrypted record."""

    pending: Pending | None = None
    receipts: tuple[Receipt, ...] = ()
    installed: Installed | None = None
    high_water: int = 0
    tombstones: tuple[str, ...] = ()
    writes: int = 0

    def with_tombstone(self, jti: str) -> StateRecord:
        """A copy remembering ``jti`` among the last :data:`MAX_TOMBSTONES` handed-back bundles."""
        kept = self.tombstones if jti in self.tombstones else (*self.tombstones, jti)
        return replace(self, tombstones=kept[-MAX_TOMBSTONES:])


def _record_to_json(record: StateRecord) -> dict[str, Any]:
    def request_members(item: Pending | Receipt) -> dict[str, Any]:
        return {
            "nonce": item.nonce,
            "digest": item.digest,
            "text": item.text,
            "created": item.created,
            "license_id": item.license_id,
            "machine_id": item.machine_id,
        }

    pending = record.pending
    installed = record.installed
    return {
        "v": RECORD_VERSION,
        "pending": None
        if pending is None
        else {"kind": pending.kind.value, **request_members(pending)},
        "receipts": [{"jti": r.jti, **request_members(r)} for r in record.receipts],
        "installed": None
        if installed is None
        else {
            "bundle": installed.bundle,
            "jti": installed.jti,
            "iat": installed.iat,
            "exp": installed.exp,
            "license_id": installed.license_id,
            "machine_id": installed.machine_id,
        },
        "high_water": record.high_water,
        "tombstones": list(record.tombstones),
        "writes": record.writes,
    }


class _Malformed(Exception):
    """A decrypted record that is not what this SDK writes."""


def _members(value: object, names: set[str]) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != names:
        raise _Malformed
    return value


def _string(value: object, *, optional: bool = False) -> Any:
    if value is None and optional:
        return None
    if not isinstance(value, str):
        raise _Malformed
    return value


def _integer(value: object, *, optional: bool = False) -> Any:
    if value is None and optional:
        return None
    if not isinstance(value, int) or isinstance(value, bool):
        raise _Malformed
    return value


def _request_part(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "nonce": _string(item["nonce"]),
        "digest": _string(item["digest"]),
        "text": _string(item["text"]),
        "created": _integer(item["created"]),
    }


_REQUEST_NAMES = {"nonce", "digest", "text", "created", "license_id", "machine_id"}


def _record_from_json(document: object) -> StateRecord:
    root = _members(
        document,
        {"v", "pending", "receipts", "installed", "high_water", "tombstones", "writes"},
    )
    if root["v"] != RECORD_VERSION or isinstance(root["v"], bool):
        raise _Malformed
    pending: Pending | None = None
    if root["pending"] is not None:
        item = _members(root["pending"], {"kind", *_REQUEST_NAMES})
        kind = RequestKind(_string(item["kind"]))
        if kind is RequestKind.DEACTIVATE:
            raise _Malformed
        pending = Pending(
            kind=kind,
            license_id=_string(item["license_id"], optional=True),
            machine_id=_string(item["machine_id"], optional=True),
            **_request_part(item),
        )
    if not isinstance(root["receipts"], list) or len(root["receipts"]) > MAX_RECEIPTS:
        raise _Malformed
    receipts = []
    for raw in root["receipts"]:
        item = _members(raw, {"jti", *_REQUEST_NAMES})
        receipts.append(
            Receipt(
                jti=_string(item["jti"]),
                license_id=_string(item["license_id"]),
                machine_id=_string(item["machine_id"]),
                **_request_part(item),
            )
        )
    installed: Installed | None = None
    if root["installed"] is not None:
        item = _members(
            root["installed"], {"bundle", "jti", "iat", "exp", "license_id", "machine_id"}
        )
        installed = Installed(
            bundle=_string(item["bundle"]),
            jti=_string(item["jti"]),
            iat=_integer(item["iat"]),
            exp=_integer(item["exp"], optional=True),
            license_id=_string(item["license_id"]),
            machine_id=_string(item["machine_id"]),
        )
    tombstones = root["tombstones"]
    if not isinstance(tombstones, list) or len(tombstones) > MAX_TOMBSTONES:
        raise _Malformed
    return StateRecord(
        pending=pending,
        receipts=tuple(receipts),
        installed=installed,
        high_water=_integer(root["high_water"]),
        tombstones=tuple(_string(jti) for jti in tombstones),
        writes=_integer(root["writes"]),
    )


class Sealer:
    """Seals and opens the record under the key of one (licence, account, product, machine)."""

    __slots__ = ("_key",)

    def __init__(
        self, license_key: str, account_id: str, product_id: str, fingerprint: str
    ) -> None:
        """Derive the sealing key."""
        self._key = derive_offline_state_key(license_key, account_id, product_id, fingerprint)

    def __reduce__(self) -> NoReturn:
        """The derived key is never serialised or copied."""
        raise TypeError("a Sealer cannot be pickled or copied")

    def seal(self, record: StateRecord) -> bytes:
        """``nonce(12) || ciphertext || tag(16)`` with a fresh random nonce."""
        plaintext = json.dumps(_record_to_json(record), separators=(",", ":")).encode("utf-8")
        nonce = secrets.token_bytes(NONCE_LENGTH)
        return nonce + aes_gcm.encrypt(self._key, nonce, plaintext, aad=STATE_AAD)

    def open(self, blob: bytes) -> StateRecord:
        """Authenticate and decode a record.

        Raises:
            StateTampered: For every failure, authentication or shape alike: to a caller a
                damaged file and a forged one are the same thing.
        """
        if len(blob) < NONCE_LENGTH + TAG_LENGTH:
            raise StateTampered("record too short")
        try:
            plaintext = aes_gcm.decrypt(
                self._key, blob[:NONCE_LENGTH], blob[NONCE_LENGTH:], aad=STATE_AAD
            )
        except InvalidTag as exc:
            raise StateTampered("the record does not open") from exc
        try:
            return _record_from_json(loads_strict(plaintext))
        except (_Malformed, ValueError, RecursionError, KeyError) as exc:
            raise StateTampered("malformed record") from exc

    def __repr__(self) -> str:
        """Never show the key."""
        return "Sealer(<redacted>)"


PENDING_MAX_AGE_SECONDS = 30 * 24 * 3600
"""A request waits this long for its bundle: the server's own freshness window."""
PENDING_IAT_SKEW_SECONDS = 300
"""How far before its request a bundle's ``iat`` may lie."""
PENDING_FUTURE_SKEW_SECONDS = 300
"""A pending request created more than this far after the trusted time is not live."""
RECEIPT_MAX_AGE_SECONDS = 7 * 24 * 3600
"""A stored receipt older than this is re-minted when shown: the server refuses 30-day-old ones."""
