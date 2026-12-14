"""The default state backend: one sealed file in a directory the SDK owns.

A write goes to a temporary file in the same directory, is synced, and is renamed over the
record, so an interrupted write leaves the previous record intact. Leftover temporary files
of an interrupted write are removed by the next ``store`` once they are a minute old (a
write in flight in another process is safe).

The file mode is ``0600`` and a directory the backend creates is ``0700`` (POSIX; Windows
applies the directory's ACL). A directory that already exists is never re-chmodded: its mode
is the caller's. Reads refuse a symbolic link, a file that is not regular and anything over
2 MiB. A directory or other non-regular entry at the state path is damage the backend never
deletes: ``store`` names the path and asks for its removal.
"""

from __future__ import annotations

import contextlib
import errno
import os
import secrets
import stat
import sys
import time
from collections.abc import Callable, Mapping
from pathlib import Path

from tamga.offline.errors import OfflineConfigError, StateBackendError, StateTampered
from tamga.offline.request import is_canonical_uuid

STATE_FILE_NAME = "offline-state.bin"
MAX_STATE_FILE_BYTES = 2 * 1024 * 1024
"""A sealed record is a few KB; anything larger is not one, and an unbounded read of a file
an attacker can replace would be a memory bomb."""
STALE_TEMP_AGE_SECONDS = 60
RENAME_ATTEMPTS = 5
RENAME_RETRY_DELAY_SECONDS = 0.05
TEMP_PREFIX = ".state-"
TEMP_SUFFIX = ".tmp"

# Windows error codes meaning another process briefly holds the file.
_WIN_ACCESS_DENIED = 5
_WIN_SHARING_VIOLATION = 32
_NO_FOLLOW = getattr(os, "O_NOFOLLOW", 0)
_CLOSE_ON_EXEC = getattr(os, "O_CLOEXEC", 0)
_BINARY = getattr(os, "O_BINARY", 0)


def _is_transient_rename_error(platform: str, exc: OSError) -> bool:
    return platform == "win32" and (
        isinstance(exc, PermissionError)
        or getattr(exc, "winerror", None) in {_WIN_ACCESS_DENIED, _WIN_SHARING_VIOLATION}
    )


def retry_rename(
    rename: Callable[[], None],
    platform: str,
    sleep: Callable[[float], None] = time.sleep,
) -> None:
    """Run ``rename``, retrying a transient Windows refusal up to five times.

    Other errors, and every error on other platforms, are final.
    """
    for attempt in range(RENAME_ATTEMPTS):
        try:
            rename()
        except OSError as exc:
            if not _is_transient_rename_error(platform, exc) or attempt == RENAME_ATTEMPTS - 1:
                raise
            sleep(RENAME_RETRY_DELAY_SECONDS)
        else:
            return


def _sync_directory(directory: str) -> None:
    """Flush the rename itself where a directory can be opened and synced.

    Windows cannot, and NTFS journals the rename.
    """
    if sys.platform == "win32":
        return
    fd = os.open(directory, os.O_RDONLY | _CLOSE_ON_EXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class FileStateBackend:
    """Keeps the sealed record in ``<directory>/offline-state.bin``.

    Nothing is touched on disk until the first :meth:`store`.
    """

    def __init__(self, directory: str | os.PathLike[str]) -> None:
        """Create a backend for ``directory``.

        Raises:
            OfflineConfigError: If the directory is empty.
        """
        text = os.fspath(directory)
        if not text:
            raise OfflineConfigError("the state directory is empty")
        self._dir = text
        self._path = os.path.join(text, STATE_FILE_NAME)
        # Seams for tests: a failing directory sync, a swap between lstat and open, the
        # clock and the platform the rename retry keys on.
        self._sync_dir: Callable[[str], None] = _sync_directory
        self._after_lstat: Callable[[], None] | None = None
        self._now: Callable[[], float] = time.time
        self._sleep: Callable[[float], None] = time.sleep
        self._platform = sys.platform

    @property
    def path(self) -> str:
        """The record's file path."""
        return self._path

    def __repr__(self) -> str:
        """Name the directory only."""
        return f"FileStateBackend({self._dir!r})"

    def load(self) -> bytes | None:
        """The stored record, or ``None`` when nothing was stored yet.

        Raises:
            StateTampered: If the entry is a symbolic link, not a regular file, swapped
                while being read, or over 2 MiB.
            StateBackendError: On any other I/O failure.
        """
        try:
            before = os.lstat(self._path)
        except (FileNotFoundError, NotADirectoryError):
            return None
        except OSError as exc:
            raise StateBackendError("could not read the offline state") from exc
        if not stat.S_ISREG(before.st_mode):
            raise StateTampered("the state entry is not a regular file")
        if self._after_lstat is not None:
            self._after_lstat()
        return self._read_checked(before)

    def _read_checked(self, before: os.stat_result) -> bytes:
        try:
            fd = os.open(self._path, os.O_RDONLY | _NO_FOLLOW | _CLOSE_ON_EXEC | _BINARY)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise StateTampered("the state entry is a symbolic link") from exc
            raise StateBackendError("could not read the offline state") from exc
        try:
            opened = os.fstat(fd)
            # The handle must be the very file that was checked, or it is not the state file.
            if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(before, opened):
                raise StateTampered("the state file changed while it was being read")
            with os.fdopen(fd, "rb", closefd=False) as handle:
                data = handle.read(MAX_STATE_FILE_BYTES + 1)
        except OSError as exc:
            raise StateBackendError("could not read the offline state") from exc
        finally:
            os.close(fd)
        if len(data) > MAX_STATE_FILE_BYTES:
            raise StateTampered(f"the state file is larger than {MAX_STATE_FILE_BYTES} bytes")
        return data

    def store(self, data: bytes) -> None:
        """Replace the record atomically.

        Once the rename has landed the record is stored: the directory sync after it is
        best effort and its failure is not an error, because reporting a write that did
        happen as failed would make the caller retry or roll back something already durable.

        Raises:
            StateBackendError: If the directory cannot be created, the path holds a
                directory or other non-regular entry, or the write fails.
        """
        try:
            _make_private_dirs(self._dir)
            self._refuse_non_regular_target()
            self._sweep_stale_temps()
            temp = self._write_temp(bytes(data))
            try:
                retry_rename(lambda: os.replace(temp, self._path), self._platform, self._sleep)
            except OSError:
                _remove_quietly(temp)
                raise
        except OSError as exc:
            raise StateBackendError("could not write the offline state") from exc
        # Best effort by contract, see above.
        with contextlib.suppress(OSError):
            self._sync_dir(self._dir)

    def _refuse_non_regular_target(self) -> None:
        try:
            info = os.lstat(self._path)
        except FileNotFoundError:
            return
        if not stat.S_ISREG(info.st_mode):
            raise StateBackendError(f"{self._path} is not a regular file; remove it and try again")

    def _write_temp(self, data: bytes) -> str:
        name = os.path.join(self._dir, f"{TEMP_PREFIX}{secrets.token_hex(8)}{TEMP_SUFFIX}")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NO_FOLLOW | _CLOSE_ON_EXEC | _BINARY
        fd = os.open(name, flags, 0o600)
        try:
            with os.fdopen(fd, "wb") as handle:
                fd = -1
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
        except BaseException:
            if fd != -1:
                os.close(fd)
            _remove_quietly(name)
            raise
        return name

    def _sweep_stale_temps(self) -> None:
        """Remove this backend's temp files that a crashed write left behind.

        Failures are ignored: a leftover is clutter, never a wrong record.
        """
        now = self._now()
        try:
            with os.scandir(self._dir) as entries:
                for entry in entries:
                    if not (
                        entry.name.startswith(TEMP_PREFIX) and entry.name.endswith(TEMP_SUFFIX)
                    ):
                        continue
                    try:
                        info = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if stat.S_ISREG(info.st_mode) and now - info.st_mtime >= STALE_TEMP_AGE_SECONDS:
                        _remove_quietly(entry.path)
        except OSError:
            return


def _remove_quietly(path: str) -> None:
    with contextlib.suppress(OSError):
        os.unlink(path)


def _make_private_dirs(directory: str) -> None:
    """Create ``directory`` and missing ancestors with mode 0700; existing ones are untouched."""
    missing: list[str] = []
    current = os.path.abspath(directory)
    while not os.path.isdir(current):
        missing.append(current)
        parent = os.path.dirname(current)
        if parent == current:
            break
        current = parent
    for path in reversed(missing):
        try:
            os.mkdir(path, 0o700)
        except FileExistsError:
            if not os.path.isdir(path):
                raise
            continue
        if sys.platform != "win32":
            os.chmod(path, 0o700)  # the umask may have narrowed or widened the mkdir mode


def default_state_dir(
    account_id: str,
    product_id: str,
    *,
    platform: str | None = None,
    environ: Mapping[str, str] | None = None,
    home: Callable[[], Path] = Path.home,
) -> str:
    r"""Where :class:`FileStateBackend` keeps the record when no directory is named.

    Linux ``$XDG_DATA_HOME/tamga/<account>/<product>`` (an absolute path, else
    ``~/.local/share``), macOS ``~/Library/Application Support/tamga/...``, Windows
    ``%LOCALAPPDATA%\tamga\...``. iOS and Android have no default: pass a directory (on
    Android the app's no-backup files directory, so a backup restore cannot bring an old
    record back).

    Raises:
        OfflineConfigError: If an id is not a canonical UUID, the platform has no default
            or the base directory cannot be found.
    """
    if not is_canonical_uuid(account_id) or not is_canonical_uuid(product_id):
        raise OfflineConfigError("account and product ids must be canonical UUIDs")
    system = sys.platform if platform is None else platform
    env = os.environ if environ is None else environ
    if system in {"ios", "android"}:
        raise OfflineConfigError(f"{system} has no default state directory: pass one")
    if system == "win32":
        base = env.get("LOCALAPPDATA", "")
        if not base:
            raise OfflineConfigError("LOCALAPPDATA is not set: pass a state directory")
        return os.path.join(base, "tamga", account_id, product_id)
    if system != "darwin":
        xdg = env.get("XDG_DATA_HOME", "")
        if xdg and os.path.isabs(xdg):
            return os.path.join(xdg, "tamga", account_id, product_id)
    try:
        home_dir = str(home())
    except (RuntimeError, KeyError, OSError) as exc:
        raise OfflineConfigError("no home directory: pass a state directory") from exc
    if system == "darwin":
        return os.path.join(
            home_dir, "Library", "Application Support", "tamga", account_id, product_id
        )
    return os.path.join(home_dir, ".local", "share", "tamga", account_id, product_id)
