"""Installation identity and the heartbeat sequence.

A container has no stable hardware identity, so the application carries its own: a
random installation id created once and kept with the application's data, from
which the fingerprint is derived. The same stored blob holds the latest heartbeat
sequence the server issued, so a copy of the data carries both and the server can
see that two copies are running.
"""

from __future__ import annotations

import contextlib
import errno
import hashlib
import json
import os
import re
import secrets
import tempfile
import threading
import time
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
#: Longest wait for another process, which holds the lock across a heartbeat request.
_LOCK_TIMEOUT_SECONDS = 120.0
_LOCK_POLL_SECONDS = 0.05
# Hard links are how a file is created only if absent; some volumes have none.
_NO_HARD_LINKS = {errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP, errno.ENOSYS}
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
    """A random value per process, kept in memory only (a forked child gets its own).

    A change of boot alone is not a clone signal: the server looks for sequence
    conflicts, a repeated or older value presented by a boot other than the one
    that advanced it.
    """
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
    """One plain file, replaced atomically, mode 0600, with a lock file beside it."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self._path = Path(path)

    @contextlib.contextmanager
    def lock(self) -> Iterator[None]:
        """Exclude other processes, as the offline state backend does.

        The kernel drops the lock with a process that dies holding it.
        """
        # Imported here: the offline package imports the fingerprint helpers, which import this.
        from tamga.offline.file_backend import _open_unfollowed, _try_lock

        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0)
        fd = _open_unfollowed(f"{self._path}.lock", flags)
        try:
            deadline = time.monotonic() + _LOCK_TIMEOUT_SECONDS
            while not _try_lock(fd):
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"{self._path}.lock is held by another process")
                time.sleep(_LOCK_POLL_SECONDS)
            yield
        finally:
            os.close(fd)

    def load(self) -> bytes | None:
        try:
            return self._path.read_bytes()
        except FileNotFoundError:
            return None

    def store(self, data: bytes) -> None:
        with self._temporary(data) as temp:
            os.replace(temp, self._path)

    def create(self, data: bytes) -> bool:
        """Write the first record; ``False`` when one is already there, which is kept."""
        with self._temporary(data) as temp:
            try:
                os.link(temp, self._path)
            except FileExistsError:
                return False
            except OSError as exc:
                if exc.errno not in _NO_HARD_LINKS:
                    raise
                # Under the lock, so no other SDK process is creating it meanwhile.
                os.replace(temp, self._path)
        return True

    @contextlib.contextmanager
    def _temporary(self, data: bytes) -> Iterator[str]:
        handle, temp = tempfile.mkstemp(dir=self._path.parent, prefix=f".{self._path.name}.")
        try:
            with os.fdopen(handle, "wb") as sink:
                sink.write(data)
                sink.flush()
                os.fsync(sink.fileno())
            yield temp
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(temp)


class InstallationIdentity:
    """The identity of one installation of the application.

    ``storage`` has the offline module's ``StateBackend`` shape (``load()``,
    ``store(data)``, ``lock()``), so a database row or a keychain works. Keep it
    with the application's data, not in the image, and do not share one record
    with an ``OfflineActivator``. Calls are serialised within one object, and
    inside ``storage.lock()`` when the storage has one; a sequenced heartbeat
    holds it from reading the value until the next one is saved. Several
    processes (gunicorn workers, a CLI beside a daemon) may share one identity
    only through storage with a working cross-process ``lock()``, as
    ``from_file`` has; ``lock()`` is optional only for single-process storage.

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
        with self._lock, self._storage_lock():
            data = self._load()
            record = self._create() if data is None else _decode(data)
            yield record, self._save

    @contextlib.contextmanager
    def _storage_lock(self) -> Iterator[None]:
        lock = getattr(self._storage, "lock", None)
        if lock is None:
            yield
            return
        entered = False
        try:
            with lock():
                entered = True
                yield
        except InstallationIdentityError:
            raise
        except Exception as exc:
            if entered:
                raise
            raise InstallationIdentityError(
                kind="storage", detail=f"could not lock the installation identity: {exc}"
            ) from exc

    def _load(self) -> bytes | None:
        try:
            return self._storage.load()
        except Exception as exc:
            raise InstallationIdentityError(
                kind="storage", detail=f"could not load the installation identity: {exc}"
            ) from exc

    def _create(self) -> InstallationRecord:
        record = InstallationRecord(str(uuid.uuid4()), None)
        if not isinstance(self._storage, _FileStorage):
            self._save(record)
            return record
        try:
            created = self._storage.create(_encode(record))
        except OSError as exc:
            raise InstallationIdentityError(
                kind="storage", detail=f"could not save the installation identity: {exc}"
            ) from exc
        if created:
            return record
        theirs = self._load()
        if theirs is None:
            raise InstallationIdentityError(
                kind="storage", detail="the installation identity vanished"
            )
        return _decode(theirs)

    def _save(self, record: InstallationRecord) -> None:
        try:
            self._storage.store(_encode(record))
        except Exception as exc:
            raise InstallationIdentityError(
                kind="storage", detail=f"could not save the installation identity: {exc}"
            ) from exc
