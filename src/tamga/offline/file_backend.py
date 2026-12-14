"""The default state backend: one sealed file in a directory the SDK owns.

A write goes to a temporary file in the same directory, is synced, and is renamed over the
record, so an interrupted write leaves the previous record intact. Leftover temporary files
of an interrupted write are removed by the next ``store`` once they are a minute old (a
write in flight in another process is safe).

The file mode is ``0600`` and a directory the backend creates is ``0700`` (POSIX; Windows
applies the directory's ACL). A directory that already exists is never re-chmodded: its mode
is the caller's. Reads refuse a symbolic link, a file that is not regular and anything over
2 MiB (``StateTampered``). ``store`` replaces a symbolic link at the state path (the rename
lands on the link itself, its target is never touched), so a damaged state recovers. A
directory or other non-regular entry (FIFO, socket, device) is damage the backend never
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
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path

from tamga.offline.errors import OfflineConfigError, StateBackendError, StateTampered
from tamga.offline.request import is_canonical_uuid

STATE_FILE_NAME = "offline-state-python-v1.bin"
"""One name per SDK (``offline-state-<sdk>-v1.bin``): the plaintext layout is each SDK's own, so
two SDKs sharing a directory must not open each other's record (it would authenticate, then
fail to parse, and read as ``STATE_TAMPERED``). The key derivation and AAD are unchanged."""
MAX_STATE_FILE_BYTES = 2 * 1024 * 1024
"""A sealed record is a few KB; anything larger is not one, and an unbounded read of a file
an attacker can replace would be a memory bomb."""
LOCK_FILE_NAME = "offline-state.lock"
LOCK_TIMEOUT_SECONDS = 10.0
LOCK_POLL_SECONDS = 0.01
STALE_TEMP_AGE_SECONDS = 60
RENAME_ATTEMPTS = 5
RENAME_RETRY_DELAY_SECONDS = 0.05
TEMP_PREFIX = ".state-"
TEMP_SUFFIX = ".tmp"

# Windows error codes meaning another process briefly holds the file.
_WIN_ACCESS_DENIED = 5
_WIN_SHARING_VIOLATION = 32
# What open(2) answers for a socket or device it cannot open: ENXIO on Linux, EOPNOTSUPP on macOS.
_OPEN_ON_SPECIAL_FILE = {errno.EOPNOTSUPP, errno.ENOTSUP}
# msvcrt.locking: EACCES when another process holds the range, EDEADLOCK after its retries.
_LOCK_BUSY = {errno.EACCES, getattr(errno, "EDEADLOCK", errno.EDEADLK)}
_LOCK_UNSUPPORTED = {errno.ENOLCK, errno.ENOSYS, errno.EOPNOTSUPP, errno.ENOTSUP}
_NO_FOLLOW = getattr(os, "O_NOFOLLOW", 0)
_NON_BLOCK = getattr(os, "O_NONBLOCK", 0)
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


if sys.platform == "win32":
    import ctypes
    import ctypes.wintypes as wt
    import msvcrt

    _GENERIC_READ = 0x80000000
    _GENERIC_WRITE = 0x40000000
    _SHARE_ALL = 0x00000007  # read, write and delete: a rename over an open file is allowed
    _CREATE_NEW_OR_OPEN = 4  # OPEN_ALWAYS
    _OPEN_EXISTING = 3
    _FILE_ATTRIBUTE_NORMAL = 0x00000080
    _FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
    _INVALID_HANDLE = wt.HANDLE(-1).value

    def _open_windows(path: str, flags: int) -> int:
        """Open ``path`` itself: a symbolic link or junction is not followed (``os.open`` does)."""
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        create = kernel32.CreateFileW
        create.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, wt.LPVOID, wt.DWORD, wt.DWORD, wt.HANDLE]
        create.restype = wt.HANDLE
        writable = bool(flags & (os.O_WRONLY | os.O_RDWR))
        handle = create(
            path,
            _GENERIC_READ | (_GENERIC_WRITE if writable else 0),
            _SHARE_ALL,
            None,
            _CREATE_NEW_OR_OPEN if flags & os.O_CREAT else _OPEN_EXISTING,
            _FILE_ATTRIBUTE_NORMAL | _FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
        if handle in (None, _INVALID_HANDLE):
            raise ctypes.WinError(ctypes.get_last_error())
        return msvcrt.open_osfhandle(handle, os.O_RDONLY)


def _open_unfollowed(path: str, flags: int, mode: int = 0o600) -> int:
    """``os.open`` that never follows a link, checked on the handle that was opened.

    POSIX uses ``O_NOFOLLOW``. Windows opens the entry itself (``FILE_FLAG_OPEN_REPARSE_POINT``)
    and refuses it when the handle says it is a reparse point, so symbolic links and junctions
    are seen without a separate path lookup that could be raced.

    Raises:
        OSError: ``ELOOP`` for a link or junction; whatever the open raises otherwise.
    """
    if sys.platform == "win32":
        fd = _open_windows(path, flags)
        if getattr(os.fstat(fd), "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            os.close(fd)
            raise OSError(errno.ELOOP, "the entry is a symbolic link or junction", path)
        return fd
    return os.open(path, flags | _NO_FOLLOW, mode)


def _try_lock(fd: int) -> bool:
    """Take an exclusive lock on ``fd`` without blocking; ``False`` when another holder has it."""
    if sys.platform == "win32":
        import msvcrt

        try:
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        except OSError as exc:
            if exc.errno in _LOCK_BUSY:  # held by someone else
                return False
            raise
        return True
    import fcntl

    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        if exc.errno in {errno.EWOULDBLOCK, errno.EAGAIN, errno.EACCES}:
            return False
        raise
    return True


def _fsync(fd: int) -> None:
    """Flush ``fd`` to the medium. ``fsync`` on macOS only reaches the drive's cache."""
    if sys.platform == "darwin":
        import fcntl

        with contextlib.suppress(OSError):
            fcntl.fcntl(fd, fcntl.F_FULLFSYNC)
            return
    os.fsync(fd)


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
    """Keeps the sealed record in ``<directory>/offline-state-python-v1.bin``.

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
        self._dir = os.path.abspath(text)  # a later chdir must not move the state (A32)
        self._path = os.path.join(self._dir, STATE_FILE_NAME)
        self._lock_path = os.path.join(self._dir, LOCK_FILE_NAME)
        self._lock_timeout = LOCK_TIMEOUT_SECONDS
        # Seams for tests: a failing directory sync, the
        # clock and the platform the rename retry keys on.
        self._sync_dir: Callable[[str], None] = _sync_directory
        self._now: Callable[[], float] = time.time
        self._monotonic: Callable[[], float] = time.monotonic
        self._sleep: Callable[[float], None] = time.sleep
        self._platform = sys.platform

    @property
    def path(self) -> str:
        """The record's file path."""
        return self._path

    def __repr__(self) -> str:
        """Name the directory only."""
        return f"FileStateBackend({self._dir!r})"

    @contextlib.contextmanager
    def lock(self) -> Iterator[None]:
        """Hold an exclusive advisory lock on a sibling lock file.

        The activator takes it around every read-modify-write, so two processes sharing the
        directory cannot overwrite each other's change (``flock`` on POSIX, ``LockFileEx``
        through ``msvcrt.locking`` on Windows; the kernel drops it with the process). The lock
        file is created ``0600`` next to the record and never deleted.

        Raises:
            StateBackendError: If the lock file cannot be opened or the lock is not granted
                within 10 seconds, the lock file is not a regular file or the
                filesystem does not support locking (the call fails closed rather than
                run unlocked).
        """
        try:
            _make_private_dirs(self._dir)
            fd = _open_unfollowed(
                self._lock_path,
                os.O_RDWR | os.O_CREAT | _NON_BLOCK | _CLOSE_ON_EXEC | _BINARY,
            )
        except OSError as exc:
            raise StateBackendError("could not open the offline state lock") from exc
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise StateBackendError(f"{self._lock_path} is not a regular file")
            self._acquire(fd)
            yield
        finally:
            os.close(fd)  # closing drops the lock

    def _acquire(self, fd: int) -> None:
        deadline = self._monotonic() + self._lock_timeout  # never the wall clock (A38)
        try:
            while not _try_lock(fd):
                if self._monotonic() >= deadline:
                    raise StateBackendError("timed out waiting for the offline state lock")
                self._sleep(LOCK_POLL_SECONDS)
        except (OSError, ImportError) as exc:
            if isinstance(exc, ImportError) or exc.errno in _LOCK_UNSUPPORTED:
                raise StateBackendError(
                    "this filesystem or platform does not support locking the offline state"
                ) from exc
            raise StateBackendError("could not lock the offline state") from exc

    def load(self) -> bytes | None:
        """The stored record, or ``None`` when nothing was stored yet.

        Every check runs on the opened handle: it is opened without following a symbolic
        link and without blocking (so a FIFO cannot hang a caller that holds a lock), then
        ``fstat`` must say a regular file within the size cap. Nothing is compared with an
        earlier ``lstat``, so a file that a concurrent :meth:`store` legitimately replaced
        while this ran is not tampering.

        Raises:
            StateTampered: If the entry is a symbolic link, not a regular file or over 2 MiB.
            StateBackendError: On any other I/O failure.
        """
        try:
            fd = _open_unfollowed(self._path, os.O_RDONLY | _NON_BLOCK | _CLOSE_ON_EXEC | _BINARY)
        except (FileNotFoundError, NotADirectoryError):
            return None
        except OSError as exc:
            raise self._open_failure(exc) from exc
        try:
            opened = os.fstat(fd)
            if not stat.S_ISREG(opened.st_mode):
                raise StateTampered("the state entry is not a regular file")
            with os.fdopen(fd, "rb", closefd=False) as handle:
                data = handle.read(MAX_STATE_FILE_BYTES + 1)
        except OSError as exc:
            raise StateBackendError("could not read the offline state") from exc
        finally:
            os.close(fd)
        if len(data) > MAX_STATE_FILE_BYTES:
            raise StateTampered(f"the state file is larger than {MAX_STATE_FILE_BYTES} bytes")
        return data

    def _open_failure(self, exc: OSError) -> StateTampered | StateBackendError:
        """Classify a failed open: a link or a directory is damage, anything else is I/O."""
        if exc.errno in {errno.ELOOP, errno.EMLINK}:  # FreeBSD answers EMLINK
            return StateTampered("the state entry is a symbolic link")
        if exc.errno in {errno.EISDIR, errno.EACCES, errno.ENXIO, *_OPEN_ON_SPECIAL_FILE}:
            # Windows cannot open a directory for reading and a socket answers ENXIO: the
            # path itself says whether this is damage or a plain I/O failure.
            try:
                mode = os.lstat(self._path).st_mode
            except OSError:
                return StateBackendError("could not read the offline state")
            if not stat.S_ISREG(mode):
                return StateTampered("the state entry is not a regular file")
        return StateBackendError("could not read the offline state")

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
        # A symbolic link is replaced itself, never followed: the rename lands on the link,
        # which is how a state path an attacker linked elsewhere is recovered from. Anything
        # else that is not a regular file (a directory, FIFO, socket, device) is left alone.
        if not (stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)):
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
                _fsync(handle.fileno())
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
    absolute = Path(os.path.abspath(directory))
    missing = [str(path) for path in (absolute, *absolute.parents) if not path.is_dir()]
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
