"""Installation identity and the heartbeat sequence.

A container has no stable hardware identity, so the application carries its own: a
random installation id created once and kept with the application's data, from
which the fingerprint is derived. The same stored blob holds the latest heartbeat
sequence the server issued, so a copy of the data carries both and the server can
see that two copies are running.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import secrets
import tempfile
import threading
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from tamga.errors import InstallationIdentityError

if TYPE_CHECKING:
    from tamga.models.machine import MachineResource
    from tamga.offline.state import StateBackend

#: ``metadata.fingerprint.scheme`` of an installation fingerprint.
INSTALLATION_SCHEME = "tamga-install-v1"
#: ``metadata.fingerprint.source`` of an installation fingerprint.
INSTALLATION_SOURCE = "installation-id"

_MAX_SEQUENCE_LENGTH = 128
_UUID_V4 = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")


@dataclass(frozen=True)
class InstallationFingerprint:
    """A fingerprint derived from an installation id; pass it to ``activate_machine``.

    Attributes:
        value: 64 lowercase hex characters, the fingerprint sent to the server.
    """

    value: str

    def metadata(self) -> dict[str, Any]:
        """The ``metadata`` entry that records where the fingerprint came from."""
        return {"fingerprint": {"scheme": INSTALLATION_SCHEME, "source": INSTALLATION_SOURCE}}


def installation_fingerprint(installation_id: str) -> InstallationFingerprint:
    """``lowercase_hex(SHA-256("tamga-install-v1:" + installation_id))``."""
    digest = hashlib.sha256(f"{INSTALLATION_SCHEME}:{installation_id}".encode("ascii"))
    return InstallationFingerprint(digest.hexdigest())


@dataclass(frozen=True)
class HeartbeatSequence:
    """The answer to a heartbeat that carried the sequence.

    Attributes:
        machine: The machine resource.
        sequence_status: ``ENROLLED``, ``OK``, ``DUPLICATE``, ``REGRESSED``,
            ``UNKNOWN`` or ``RESET``; ``None`` from a server that sends none.
    """

    machine: MachineResource
    sequence_status: str | None


@dataclass(frozen=True)
class InstallationRecord:
    """The plaintext of the stored blob."""

    installation_id: str
    sequence: str | None


_boot: tuple[int, str] | None = None


def process_boot_nonce() -> str:
    """A random value per process, kept in memory only (a forked child gets its own)."""
    global _boot
    if _boot is None or _boot[0] != os.getpid():
        _boot = (os.getpid(), secrets.token_hex(16))
    return _boot[1]


def is_sequence_value(value: object) -> bool:
    """Whether ``value`` is a sequence the SDK can store and send back."""
    return isinstance(value, str) and 0 < len(value) <= _MAX_SEQUENCE_LENGTH


def _decode(data: bytes) -> InstallationRecord:
    try:
        parsed = json.loads(data.decode("utf-8"))
        installation_id = parsed["installation_id"]
        sequence = parsed["sequence"]
        valid = (
            parsed["v"] == 1
            and isinstance(installation_id, str)
            and _UUID_V4.fullmatch(installation_id) is not None
            and (sequence is None or is_sequence_value(sequence))
        )
    except (ValueError, KeyError, TypeError):
        valid = False
    if not valid:
        raise InstallationIdentityError(
            kind="corrupt",
            detail="the stored installation identity is not readable; restore it, or delete it "
            "to create a new identity (a new machine to the server)",
        )
    return InstallationRecord(installation_id, sequence)


def _encode(record: InstallationRecord) -> bytes:
    body = {"v": 1, "installation_id": record.installation_id, "sequence": record.sequence}
    return json.dumps(body, separators=(",", ":")).encode("utf-8")


class _FileStorage:
    """One plain file, replaced atomically, mode 0600."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self._path = Path(path)

    def load(self) -> bytes | None:
        try:
            return self._path.read_bytes()
        except FileNotFoundError:
            return None

    def store(self, data: bytes) -> None:
        handle, temp = tempfile.mkstemp(dir=self._path.parent, prefix=f".{self._path.name}.")
        try:
            with os.fdopen(handle, "wb") as sink:
                sink.write(data)
                sink.flush()
                os.fsync(sink.fileno())
            os.replace(temp, self._path)
        except BaseException:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(temp)
            raise


class InstallationIdentity:
    """The identity of one installation of the application.

    ``storage`` has the offline module's ``StateBackend`` shape (``load()``,
    ``store(data)``, optionally ``lock()``), so a database row or a keychain
    works. Keep it with the application's data, not in the image, and do not
    share one record with an ``OfflineActivator``. Calls are serialised within
    one object, and inside ``storage.lock()`` when the storage has one.

    A stored blob the SDK cannot read is never replaced: a new identity is a new
    machine (a new seat) to the server.
    """

    def __init__(self, storage: StateBackend) -> None:
        """Keep the identity in ``storage``; see the class docstring."""
        if not callable(getattr(storage, "load", None)) or not callable(
            getattr(storage, "store", None)
        ):
            raise TypeError("InstallationIdentity needs a storage with load() and store()")
        self._storage = storage
        self._lock = threading.Lock()

    @classmethod
    def from_file(cls, path: str | os.PathLike[str]) -> InstallationIdentity:
        """An identity kept in the file ``path``, whose directory must exist."""
        return cls(_FileStorage(path))

    def id(self) -> str:
        """The installation id, created and stored on the first call."""
        with self.exclusive() as (record, _save):
            return record.installation_id

    def fingerprint(self) -> InstallationFingerprint:
        """The fingerprint to activate this installation with."""
        return installation_fingerprint(self.id())

    @contextlib.contextmanager
    def exclusive(
        self,
    ) -> Iterator[tuple[InstallationRecord, Callable[[InstallationRecord], None]]]:
        """Yield the stored record (creating it if there is none) and a function replacing it.

        Raises:
            tamga.errors.InstallationIdentityError: If the storage fails or the
                stored blob is unreadable.
        """
        storage_lock = getattr(self._storage, "lock", None)
        with self._lock, storage_lock() if storage_lock else contextlib.nullcontext():
            try:
                data = self._storage.load()
            except Exception as exc:
                raise InstallationIdentityError(
                    kind="storage", detail=f"could not load the installation identity: {exc}"
                ) from exc
            if data is None:
                record = InstallationRecord(str(uuid.uuid4()), None)
                self._save(record)
            else:
                record = _decode(data)
            yield record, self._save

    def _save(self, record: InstallationRecord) -> None:
        try:
            self._storage.store(_encode(record))
        except Exception as exc:
            raise InstallationIdentityError(
                kind="storage", detail=f"could not save the installation identity: {exc}"
            ) from exc
