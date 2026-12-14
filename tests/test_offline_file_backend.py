"""The file state backend: atomic replace, modes, hostile entries, temp sweep, defaults."""

from __future__ import annotations

import errno
import os
import stat
import sys
from pathlib import Path
from typing import Any

import pytest

from tamga.offline import RequestKind, file_backend
from tamga.offline.errors import OfflineConfigError, StateBackendError, StateTampered
from tamga.offline.file_backend import (
    MAX_STATE_FILE_BYTES,
    STATE_FILE_NAME,
    FileStateBackend,
    default_state_dir,
    retry_rename,
)

POSIX = sys.platform != "win32"
posix_only = pytest.mark.skipif(not POSIX, reason="POSIX modes and symlinks")
ACCOUNT = "01936f3e-0000-7000-8000-00000000a001"
PRODUCT = "01936f3e-0000-7000-8000-00000000d001"


def test_nothing_is_touched_until_the_first_store(tmp_path: Path) -> None:
    backend = FileStateBackend(tmp_path / "state")

    assert backend.load() is None
    assert not (tmp_path / "state").exists()


def test_store_then_load_round_trips_and_replaces(tmp_path: Path) -> None:
    backend = FileStateBackend(tmp_path / "a" / "b" / "c")

    backend.store(b"one")
    backend.store(b"two")

    assert backend.load() == b"two"
    assert sorted(p.name for p in (tmp_path / "a" / "b" / "c").iterdir()) == [STATE_FILE_NAME]


def test_the_default_state_file_name_is_pinned_and_belongs_to_this_sdk() -> None:
    # A43: every SDK has its own file, so two SDKs on one host for the same account and
    # product never open (and misread) each other's record.
    assert STATE_FILE_NAME == "offline-state-python-v1.bin"
    assert FileStateBackend("somewhere").path.endswith(os.sep + "offline-state-python-v1.bin")


def test_an_empty_directory_name_is_a_config_error() -> None:
    with pytest.raises(OfflineConfigError):
        FileStateBackend("")


@posix_only
def test_the_file_is_0600_and_created_directories_are_0700(tmp_path: Path) -> None:
    previous = os.umask(0o000)
    try:
        backend = FileStateBackend(tmp_path / "x" / "y")
        backend.store(b"data")
    finally:
        os.umask(previous)

    assert stat.S_IMODE(os.stat(tmp_path / "x").st_mode) == 0o700
    assert stat.S_IMODE(os.stat(tmp_path / "x" / "y").st_mode) == 0o700
    assert stat.S_IMODE(os.stat(tmp_path / "x" / "y" / STATE_FILE_NAME).st_mode) == 0o600


@posix_only
def test_an_existing_directory_is_never_rechmodded(tmp_path: Path) -> None:
    directory = tmp_path / "shared"
    directory.mkdir()
    directory.chmod(0o755)

    FileStateBackend(directory).store(b"data")

    assert stat.S_IMODE(os.stat(directory).st_mode) == 0o755


@posix_only
def test_a_symbolic_link_at_the_state_path_is_tampering_and_is_not_followed(
    tmp_path: Path,
) -> None:
    target = tmp_path / "elsewhere"
    target.write_bytes(b"secret")
    (tmp_path / STATE_FILE_NAME).symlink_to(target)

    with pytest.raises(StateTampered):
        FileStateBackend(tmp_path).load()


@posix_only  # Windows refuses to rename over a file that is held open
def test_a_file_replaced_by_a_concurrent_store_is_not_tampering(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = FileStateBackend(tmp_path)
    backend.store(b"old")
    real_fstat = os.fstat
    swapped: list[int] = []

    def replace_then_stat(fd: int) -> os.stat_result:
        if not swapped:
            swapped.append(1)
            FileStateBackend(tmp_path).store(b"new")
        return real_fstat(fd)

    monkeypatch.setattr(os, "fstat", replace_then_stat)

    assert backend.load() == b"old"
    monkeypatch.undo()
    assert backend.load() == b"new"


def test_a_directory_at_the_state_path_is_tampering_on_load(tmp_path: Path) -> None:
    (tmp_path / STATE_FILE_NAME).mkdir()

    with pytest.raises(StateTampered):
        FileStateBackend(tmp_path).load()


def test_store_refuses_a_directory_at_the_state_path_and_never_deletes_it(
    tmp_path: Path,
) -> None:
    (tmp_path / STATE_FILE_NAME).mkdir()
    (tmp_path / STATE_FILE_NAME / "keep").write_bytes(b"x")

    with pytest.raises(StateBackendError, match="remove it") as caught:
        FileStateBackend(tmp_path).store(b"data")

    assert str(tmp_path / STATE_FILE_NAME) in str(caught.value)
    assert (tmp_path / STATE_FILE_NAME / "keep").read_bytes() == b"x"


@posix_only
def test_a_fifo_at_the_state_path_is_not_a_regular_file(tmp_path: Path) -> None:
    os.mkfifo(tmp_path / STATE_FILE_NAME)

    # (the load of a FIFO is tested with a hang guard: test_a_fifo_as_the_state_file_...)
    with pytest.raises(StateBackendError):
        FileStateBackend(tmp_path).store(b"data")


def test_an_oversized_file_is_tampering_and_the_limit_is_exact(tmp_path: Path) -> None:
    backend = FileStateBackend(tmp_path)
    (tmp_path / STATE_FILE_NAME).write_bytes(b"a" * MAX_STATE_FILE_BYTES)
    assert backend.load() == b"a" * MAX_STATE_FILE_BYTES

    (tmp_path / STATE_FILE_NAME).write_bytes(b"a" * (MAX_STATE_FILE_BYTES + 1))
    with pytest.raises(StateTampered):
        backend.load()


def test_a_path_through_a_regular_file_loads_as_nothing(tmp_path: Path) -> None:
    (tmp_path / "file").write_bytes(b"x")

    assert FileStateBackend(tmp_path / "file" / "sub").load() is None


def test_a_directory_that_cannot_be_created_is_a_backend_error(tmp_path: Path) -> None:
    (tmp_path / "file").write_bytes(b"x")

    with pytest.raises(StateBackendError):
        FileStateBackend(tmp_path / "file" / "sub").store(b"data")


def test_a_failing_directory_sync_does_not_fail_the_store(tmp_path: Path) -> None:
    backend = FileStateBackend(tmp_path)

    def boom(_directory: str) -> None:
        raise OSError("fsync of a directory is not supported here")

    backend._sync_dir = boom
    backend.store(b"data")

    assert backend.load() == b"data"


def test_the_real_directory_sync_runs_on_this_platform(tmp_path: Path) -> None:
    file_backend._sync_directory(str(tmp_path))


def test_stale_temp_files_of_this_backend_are_swept_and_fresh_ones_are_not(
    tmp_path: Path,
) -> None:
    backend = FileStateBackend(tmp_path)
    old, fresh, other, directory = (
        tmp_path / ".state-aaaa.tmp",
        tmp_path / ".state-bbbb.tmp",
        tmp_path / "unrelated.tmp",
        tmp_path / ".state-dir.tmp",
    )
    for path in (old, fresh, other):
        path.write_bytes(b"x")
    directory.mkdir()
    now = 2_000_000_000.0
    os.utime(old, (now - 61, now - 61))
    os.utime(fresh, (now - 59, now - 59))
    os.utime(other, (now - 600, now - 600))
    os.utime(directory, (now - 600, now - 600))
    backend._now = lambda: now

    backend.store(b"data")

    assert not old.exists()
    assert fresh.exists()
    assert other.exists()
    assert directory.exists()
    assert backend.load() == b"data"


def test_an_interrupted_write_leaves_the_previous_record_and_a_leftover_that_is_ignored(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = FileStateBackend(tmp_path)
    backend.store(b"old")

    def crash(*_args: Any, **_kwargs: Any) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", crash)
    with pytest.raises(StateBackendError):
        backend.store(b"new")

    assert backend.load() == b"old"
    assert not [p for p in tmp_path.iterdir() if p.name.startswith(".state-")]


def test_a_failure_while_writing_removes_the_temp_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(_fd: int) -> None:
        raise OSError("io error")

    monkeypatch.setattr(file_backend, "_fsync", boom)

    with pytest.raises(StateBackendError):
        FileStateBackend(tmp_path).store(b"data")

    assert list(tmp_path.iterdir()) == []


def test_a_leftover_temp_file_does_not_disturb_load(tmp_path: Path) -> None:
    backend = FileStateBackend(tmp_path)
    backend.store(b"real")
    (tmp_path / ".state-dead.tmp").write_bytes(b"half")

    assert backend.load() == b"real"


class _Denied(PermissionError):
    def __init__(self, winerror: int) -> None:
        super().__init__(winerror, "denied")
        self.winerror = winerror


def test_a_transient_windows_rename_refusal_is_retried_up_to_five_times() -> None:
    calls: list[int] = []
    sleeps: list[float] = []

    def rename() -> None:
        calls.append(1)
        if len(calls) < 5:
            raise _Denied(32)

    retry_rename(rename, "win32", sleeps.append)

    assert len(calls) == 5
    assert sleeps == [0.05] * 4


def test_the_rename_retry_gives_up_after_five_attempts() -> None:
    calls: list[int] = []

    def rename() -> None:
        calls.append(1)
        raise _Denied(5)

    with pytest.raises(PermissionError):
        retry_rename(rename, "win32", lambda _s: None)

    assert len(calls) == 5


def test_other_errors_and_other_platforms_are_not_retried() -> None:
    calls: list[int] = []

    def refuse() -> None:
        calls.append(1)
        raise PermissionError("no")

    with pytest.raises(PermissionError):
        retry_rename(refuse, "linux", lambda _s: None)
    assert len(calls) == 1

    def other() -> None:
        calls.append(1)
        raise FileNotFoundError("gone")

    with pytest.raises(FileNotFoundError):
        retry_rename(other, "win32", lambda _s: None)
    assert len(calls) == 2


def test_store_retries_a_windows_rename_through_the_backend(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = FileStateBackend(tmp_path)
    backend._platform = "win32"
    backend._sleep = lambda _s: None
    real = os.replace
    attempts: list[int] = []

    def flaky(src: Any, dst: Any) -> None:
        attempts.append(1)
        if len(attempts) < 3:
            raise _Denied(32)
        real(src, dst)

    monkeypatch.setattr(os, "replace", flaky)
    backend.store(b"data")

    assert backend.load() == b"data"
    assert len(attempts) == 3


def test_the_repr_names_the_directory_only(tmp_path: Path) -> None:
    assert repr(FileStateBackend(tmp_path)) == f"FileStateBackend({str(tmp_path)!r})"


ABSOLUTE = os.path.abspath(os.sep + "xdg")
HOME = str(Path(os.sep + "h"))
TAIL = ("tamga", ACCOUNT, PRODUCT)


@pytest.mark.parametrize(
    ("platform", "environ", "expected"),
    [
        ("linux", {"XDG_DATA_HOME": ABSOLUTE}, os.path.join(ABSOLUTE, *TAIL)),
        ("linux", {"XDG_DATA_HOME": "relative"}, os.path.join(HOME, ".local", "share", *TAIL)),
        ("linux", {}, os.path.join(HOME, ".local", "share", *TAIL)),
        (
            "darwin",
            {"XDG_DATA_HOME": ABSOLUTE},
            os.path.join(HOME, "Library", "Application Support", *TAIL),
        ),
        ("win32", {"LOCALAPPDATA": "C:\\L"}, os.path.join("C:\\L", *TAIL)),
    ],
)
def test_the_default_directory_per_platform(
    platform: str, environ: dict[str, str], expected: str
) -> None:
    got = default_state_dir(
        ACCOUNT, PRODUCT, platform=platform, environ=environ, home=lambda: Path(HOME)
    )

    assert got == expected


@pytest.mark.parametrize(
    ("platform", "environ"),
    [("ios", {}), ("android", {}), ("win32", {}), ("win32", {"LOCALAPPDATA": ""})],
)
def test_platforms_without_a_default_ask_for_a_directory(
    platform: str, environ: dict[str, str]
) -> None:
    with pytest.raises(OfflineConfigError):
        default_state_dir(ACCOUNT, PRODUCT, platform=platform, environ=environ)


def test_the_default_directory_needs_canonical_ids_and_a_home() -> None:
    with pytest.raises(OfflineConfigError):
        default_state_dir(ACCOUNT.upper(), PRODUCT, platform="linux", environ={})
    with pytest.raises(OfflineConfigError):
        default_state_dir(ACCOUNT, "../x", platform="linux", environ={})

    def no_home() -> Path:
        raise RuntimeError("no home")

    with pytest.raises(OfflineConfigError):
        default_state_dir(ACCOUNT, PRODUCT, platform="linux", environ={}, home=no_home)


def test_the_default_directory_uses_the_running_platform_when_none_is_given() -> None:
    assert default_state_dir(ACCOUNT, PRODUCT).endswith(os.path.join("tamga", ACCOUNT, PRODUCT))


# --- A27: the advisory lock ------------------------------------------------------------------


def test_the_lock_excludes_a_second_holder_until_it_is_released(tmp_path: Path) -> None:
    import threading

    first, second = FileStateBackend(tmp_path), FileStateBackend(tmp_path)
    order: list[str] = []

    def contender() -> None:
        with second.lock():
            order.append("second")

    with first.lock():
        thread = threading.Thread(target=contender)
        thread.start()
        thread.join(0.2)
        assert thread.is_alive()
        order.append("first")
    thread.join(5)

    assert order == ["first", "second"]


def test_a_lock_that_is_never_granted_times_out(tmp_path: Path) -> None:
    holder, waiter = FileStateBackend(tmp_path), FileStateBackend(tmp_path)
    waiter._lock_timeout = 0.05

    with holder.lock(), pytest.raises(StateBackendError, match="timed out"), waiter.lock():
        pass


@posix_only
def test_the_lock_file_is_private_and_stays_after_release(tmp_path: Path) -> None:
    backend = FileStateBackend(tmp_path / "d")

    with backend.lock():
        pass

    lock = tmp_path / "d" / file_backend.LOCK_FILE_NAME
    assert stat.S_IMODE(lock.stat().st_mode) == 0o600


def test_a_lock_file_that_cannot_be_opened_is_a_backend_error(tmp_path: Path) -> None:
    blocker = tmp_path / "file"
    blocker.write_bytes(b"x")

    with pytest.raises(StateBackendError), FileStateBackend(blocker / "sub").lock():
        pass


def test_an_unexpected_lock_failure_is_a_backend_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(fd: int) -> bool:
        raise OSError(5, "I/O error")

    monkeypatch.setattr(file_backend, "_try_lock", fail)

    with pytest.raises(StateBackendError), FileStateBackend(tmp_path).lock():
        pass


@posix_only
def test_flock_refusals_other_than_contention_propagate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import fcntl

    def fail(fd: int, op: int) -> None:
        raise OSError(5, "I/O error")

    monkeypatch.setattr(fcntl, "flock", fail)

    with pytest.raises(StateBackendError), FileStateBackend(tmp_path).lock():
        pass


def test_the_windows_lock_retries_while_another_process_holds_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import types

    calls: list[int] = []

    def locking(fd: int, mode: int, nbytes: int) -> None:
        calls.append(mode)
        if len(calls) == 1:
            raise OSError(13, "locked")

    fake = types.SimpleNamespace(locking=locking, LK_NBLCK=2)
    monkeypatch.setitem(sys.modules, "msvcrt", fake)
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(file_backend, "_open_windows", os.open, raising=False)
    backend = FileStateBackend(tmp_path)
    backend._sleep = lambda _seconds: None

    with backend.lock():
        pass

    assert calls == [2, 2]


# --- A30: a link is replaced on store, every other non-regular entry is left alone ------------


@posix_only
def test_a_store_replaces_a_symbolic_link_itself_and_never_follows_it(tmp_path: Path) -> None:
    target = tmp_path / "elsewhere"
    target.write_bytes(b"outside")
    (tmp_path / STATE_FILE_NAME).symlink_to(target)
    backend = FileStateBackend(tmp_path)

    backend.store(b"record")

    assert not (tmp_path / STATE_FILE_NAME).is_symlink()
    assert backend.load() == b"record"
    assert target.read_bytes() == b"outside"


@posix_only
def test_a_dangling_symbolic_link_is_replaced_too(tmp_path: Path) -> None:
    (tmp_path / STATE_FILE_NAME).symlink_to(tmp_path / "missing")
    backend = FileStateBackend(tmp_path)

    backend.store(b"record")

    assert backend.load() == b"record"
    assert not (tmp_path / "missing").exists()


@posix_only
def test_a_fifo_survives_a_refused_store(tmp_path: Path) -> None:
    os.mkfifo(tmp_path / STATE_FILE_NAME)

    with pytest.raises(StateBackendError, match="remove it"):
        FileStateBackend(tmp_path).store(b"data")

    assert stat.S_ISFIFO(os.lstat(tmp_path / STATE_FILE_NAME).st_mode)


@posix_only
def test_a_socket_at_the_state_path_is_tampering_not_an_io_error(tmp_path: Path) -> None:
    import shutil
    import socket
    import tempfile

    short = tempfile.mkdtemp(prefix="tg")
    try:
        sock = socket.socket(socket.AF_UNIX)
        try:
            sock.bind(os.path.join(short, STATE_FILE_NAME))
            backend = FileStateBackend(short)

            with pytest.raises(StateTampered):
                backend.load()
            with pytest.raises(StateBackendError, match="remove it"):
                backend.store(b"data")
            assert stat.S_ISSOCK(os.lstat(os.path.join(short, STATE_FILE_NAME)).st_mode)
        finally:
            sock.close()
    finally:
        shutil.rmtree(short)


# --- A32: the directory is absolute from the moment of construction ---------------------------


def test_a_relative_directory_is_resolved_once_so_a_chdir_cannot_move_the_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "first").mkdir()
    (tmp_path / "second").mkdir()
    monkeypatch.chdir(tmp_path / "first")
    backend = FileStateBackend("state")

    monkeypatch.chdir(tmp_path / "second")
    backend.store(b"record")

    assert os.path.isabs(backend.path)
    assert (tmp_path / "first" / "state" / STATE_FILE_NAME).read_bytes() == b"record"
    assert not (tmp_path / "second" / "state").exists()
    assert repr(backend) == f"FileStateBackend({str(tmp_path / 'first' / 'state')!r})"


# --- PSEC-7 / R2-PY-3: a link is detected on the handle that was opened, lock file included ----


def _pretend_windows(monkeypatch: pytest.MonkeyPatch, attributes: int) -> None:
    """Run the Windows branch of the open on any platform, with ``attributes`` on the handle."""
    real_fstat = os.fstat

    def fstat(fd: int) -> Any:
        info = real_fstat(fd)
        return type("Stat", (), {"st_mode": info.st_mode, "st_file_attributes": attributes})()

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(
        file_backend, "_open_windows", lambda path, flags: os.open(path, flags), raising=False
    )
    monkeypatch.setattr(os, "fstat", fstat)


def test_a_reparse_point_at_the_state_path_is_tampering_on_windows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = FileStateBackend(tmp_path)
    backend.store(b"record")
    _pretend_windows(monkeypatch, stat.FILE_ATTRIBUTE_REPARSE_POINT)

    with pytest.raises(StateTampered, match="symbolic link"):
        backend.load()


def test_a_reparse_point_as_the_lock_file_is_refused_on_windows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _pretend_windows(monkeypatch, stat.FILE_ATTRIBUTE_REPARSE_POINT)
    monkeypatch.setattr(file_backend, "_try_lock", lambda fd: True)
    ran: list[bool] = []

    with (
        pytest.raises(StateBackendError, match="open the offline state lock"),
        FileStateBackend(tmp_path).lock(),
    ):
        ran.append(True)
    assert not ran


def test_a_plain_file_passes_the_windows_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = FileStateBackend(tmp_path)
    backend.store(b"record")
    _pretend_windows(monkeypatch, stat.FILE_ATTRIBUTE_ARCHIVE)

    assert backend.load() == b"record"


@pytest.mark.skipif(sys.platform != "win32", reason="NTFS junctions exist only on Windows")
def test_a_junction_at_the_state_path_or_the_lock_file_is_refused(tmp_path: Path) -> None:
    import subprocess

    target = tmp_path / "elsewhere"
    target.mkdir()
    state = tmp_path / "state"
    state.mkdir()
    for name in (STATE_FILE_NAME, file_backend.LOCK_FILE_NAME):
        subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(state / name), str(target)],
            check=True,
            capture_output=True,
        )
    backend = FileStateBackend(state)

    with pytest.raises(StateTampered):
        backend.load()
    with pytest.raises(StateBackendError), backend.lock():
        pass


@pytest.mark.skipif(sys.platform != "win32", reason="the real Windows open")
def test_the_real_windows_open_reads_writes_and_locks_a_regular_file(tmp_path: Path) -> None:
    backend = FileStateBackend(tmp_path)

    with backend.lock():
        backend.store(b"record")

    assert backend.load() == b"record"


# --- PY-9: platform corners --------------------------------------------------------------------


def test_freebsd_reports_a_symbolic_link_as_emlink_and_that_is_tampering(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import errno

    def refuse(*_args: Any, **_kwargs: Any) -> int:
        raise OSError(errno.EMLINK, "Too many links")

    monkeypatch.setattr(file_backend, "_open_unfollowed", refuse)

    with pytest.raises(StateTampered, match="symbolic link"):
        FileStateBackend(tmp_path).load()


@posix_only
def test_a_store_on_macos_asks_for_a_full_sync_of_the_temporary_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import fcntl

    calls: list[tuple[int, int]] = []

    def record(fd: int, command: int, *_rest: Any) -> int:
        calls.append((fd, command))
        return 0

    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(fcntl, "F_FULLFSYNC", 51, raising=False)
    monkeypatch.setattr(fcntl, "fcntl", record)
    backend = FileStateBackend(tmp_path)

    backend.store(b"record")

    assert [command for _, command in calls] == [51]
    assert backend.load() == b"record"


@posix_only
def test_a_filesystem_without_full_sync_falls_back_to_fsync(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import fcntl

    def unsupported(*_args: Any) -> int:
        raise OSError(25, "Inappropriate ioctl for device")

    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(fcntl, "F_FULLFSYNC", 51, raising=False)
    monkeypatch.setattr(fcntl, "fcntl", unsupported)
    backend = FileStateBackend(tmp_path)

    backend.store(b"record")

    assert backend.load() == b"record"


@pytest.mark.skipif(
    sys.platform != "win32", reason="only Windows refuses a rename over an open file"
)
def test_a_store_waits_for_a_reader_that_still_holds_the_file_open(tmp_path: Path) -> None:
    import threading
    import time

    backend = FileStateBackend(tmp_path)
    backend.store(b"old")
    handle = open(backend.path, "rb")  # noqa: SIM115 - held on purpose, closed by the timer
    timer = threading.Timer(0.1, handle.close)
    timer.start()
    try:
        started = time.monotonic()
        backend.store(b"new")
        assert time.monotonic() - started >= 0.05
    finally:
        timer.join()

    assert backend.load() == b"new"


# --- A35: lock file safety ---------------------------------------------------------------------


def test_the_lock_wait_is_bounded_to_ten_seconds() -> None:
    assert file_backend.LOCK_TIMEOUT_SECONDS == 10.0


@posix_only
def test_a_symbolic_link_as_the_lock_file_is_refused_and_not_followed(tmp_path: Path) -> None:
    target = tmp_path / "elsewhere"
    target.write_bytes(b"outside")
    state = tmp_path / "state"
    state.mkdir()
    (state / file_backend.LOCK_FILE_NAME).symlink_to(target)

    with pytest.raises(StateBackendError), FileStateBackend(state).lock():
        pass

    assert target.read_bytes() == b"outside"


@posix_only
def test_a_fifo_as_the_lock_file_is_refused_without_blocking(tmp_path: Path) -> None:
    os.mkfifo(tmp_path / file_backend.LOCK_FILE_NAME)

    with pytest.raises(StateBackendError, match="regular"), FileStateBackend(tmp_path).lock():
        pass


@posix_only
def test_a_filesystem_that_cannot_lock_fails_closed_with_a_clear_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import errno
    import fcntl

    def unsupported(fd: int, op: int) -> None:
        raise OSError(errno.ENOLCK, "No locks available")

    monkeypatch.setattr(fcntl, "flock", unsupported)

    ran: list[bool] = []
    with (
        pytest.raises(StateBackendError, match="does not support locking"),
        FileStateBackend(tmp_path).lock(),
    ):
        ran.append(True)
    assert not ran


@posix_only
def test_a_platform_without_the_locking_module_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(sys.modules, "fcntl", None)

    ran: list[bool] = []
    with (
        pytest.raises(StateBackendError, match="does not support locking"),
        FileStateBackend(tmp_path).lock(),
    ):
        ran.append(True)
    assert not ran


# --- A38: the bounded wait runs on a monotonic clock and sleeps on every iteration -----------


def test_the_lock_deadline_is_monotonic_and_every_retry_sleeps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(file_backend, "_try_lock", lambda fd: False)
    ticks = iter(range(10_000))
    sleeps: list[float] = []

    def sleep(seconds: float) -> None:
        sleeps.append(seconds)
        assert len(sleeps) < 100, "the wait never ended"

    backend = FileStateBackend(tmp_path)
    backend._monotonic = lambda: float(next(ticks))  # one second per reading
    backend._now = lambda: 1_700_000_000.0  # the wall clock is stuck: it must not matter
    backend._sleep = sleep

    with pytest.raises(StateBackendError, match="timed out"), backend.lock():
        pass

    assert 9 <= len(sleeps) <= 11  # one sleep per refused attempt until ten seconds passed
    assert all(seconds > 0 for seconds in sleeps)


def test_a_wall_clock_jump_backwards_does_not_extend_the_lock_wait(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(file_backend, "_try_lock", lambda fd: False)
    ticks = iter(range(10_000))
    wall = iter(range(1_700_000_000, 0, -1000))  # an NTP step backwards on every reading
    sleeps: list[float] = []

    def sleep(seconds: float) -> None:
        sleeps.append(seconds)
        assert len(sleeps) < 100, "the wait never ended"

    backend = FileStateBackend(tmp_path)
    backend._monotonic = lambda: float(next(ticks))
    backend._now = lambda: float(next(wall))
    backend._sleep = sleep

    with pytest.raises(StateBackendError, match="timed out"), backend.lock():
        pass


def test_a_lock_error_ends_the_wait_at_once_without_retrying(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    attempts: list[int] = []

    def broken(fd: int) -> bool:
        attempts.append(fd)
        raise OSError(5, "I/O error")

    monkeypatch.setattr(file_backend, "_try_lock", broken)
    backend = FileStateBackend(tmp_path)
    backend._sleep = lambda _s: pytest.fail("an error is not retried")

    with pytest.raises(StateBackendError), backend.lock():
        pass

    assert len(attempts) == 1


def test_a_socket_that_open_refuses_with_eopnotsupp_is_tampering_too(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import errno

    backend = FileStateBackend(tmp_path)
    (tmp_path / STATE_FILE_NAME).write_bytes(b"x")
    monkeypatch.setattr(
        file_backend,
        "_open_unfollowed",
        lambda *a, **k: (_ for _ in ()).throw(OSError(errno.EOPNOTSUPP, "socket")),
    )
    real_lstat = os.lstat
    monkeypatch.setattr(
        os,
        "lstat",
        lambda p, *a, **k: (
            type("S", (), {"st_mode": stat.S_IFSOCK})()
            if os.fspath(p) == backend.path
            else real_lstat(p, *a, **k)
        ),
    )

    with pytest.raises(StateTampered):
        backend.load()


# --- R2-PY-L1 / L4: only a busy lock is retried, and a hanging open fails the test -----------


def test_the_windows_lock_treats_only_a_refusal_as_busy_and_reports_real_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import types

    def locking(fd: int, mode: int, nbytes: int) -> None:
        raise OSError(5, "I/O error")  # EIO is a failure, not contention

    monkeypatch.setitem(sys.modules, "msvcrt", types.SimpleNamespace(locking=locking, LK_NBLCK=2))
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(file_backend, "_open_windows", os.open, raising=False)
    backend = FileStateBackend(tmp_path)
    backend._sleep = lambda _seconds: pytest.fail("a real error must not be retried")

    with pytest.raises(StateBackendError, match="could not lock"), backend.lock():
        pass


def _returns_within(seconds: float, call: Any, unblock: Any) -> list[BaseException]:
    """Run ``call`` on a thread; fail if it is still blocked after ``seconds``."""
    import threading

    outcome: list[BaseException] = []

    def run() -> None:
        try:
            call()
        except BaseException as exc:
            outcome.append(exc)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(seconds)
    if thread.is_alive():
        unblock()
        thread.join(5)
        pytest.fail("the call blocked on a FIFO: the open is no longer non-blocking")
    return outcome


@posix_only
def test_a_fifo_as_the_lock_file_never_blocks_the_open(tmp_path: Path) -> None:
    fifo = tmp_path / file_backend.LOCK_FILE_NAME
    os.mkfifo(fifo)

    def lock() -> None:
        with FileStateBackend(tmp_path).lock():
            pass

    def unblock() -> None:
        os.close(os.open(fifo, os.O_RDWR))

    [error] = _returns_within(5, lock, unblock)

    assert isinstance(error, StateBackendError)


@posix_only
def test_a_fifo_as_the_state_file_never_blocks_the_read(tmp_path: Path) -> None:
    fifo = tmp_path / STATE_FILE_NAME
    os.mkfifo(fifo)

    def unblock() -> None:
        os.close(os.open(fifo, os.O_RDWR))

    [error] = _returns_within(5, FileStateBackend(tmp_path).load, unblock)

    assert isinstance(error, StateTampered)


# --- the Windows open, exercised on every platform against a fake kernel32 --------------------


def _windows_variant(
    monkeypatch: pytest.MonkeyPatch, handle: Any
) -> tuple[Any, list[Any], list[Any]]:
    """Load ``file_backend`` again as if on Windows, with a fake ``CreateFileW``."""
    import ctypes
    import importlib.util
    import types

    calls: list[Any] = []

    def create_file(*args: Any) -> Any:
        calls.append(args)
        return handle

    opened: list[Any] = []
    fake_msvcrt = types.SimpleNamespace(
        open_osfhandle=lambda h, flags: opened.append((h, flags)) or 99,
        locking=lambda fd, mode, n: None,
        LK_NBLCK=2,
    )
    kernel32 = types.SimpleNamespace(CreateFileW=create_file)
    monkeypatch.setattr(ctypes, "WinDLL", lambda name, use_last_error: kernel32, raising=False)
    monkeypatch.setattr(ctypes, "get_last_error", lambda: 2, raising=False)
    monkeypatch.setattr(ctypes, "WinError", lambda code: FileNotFoundError(code), raising=False)
    monkeypatch.setitem(sys.modules, "msvcrt", fake_msvcrt)
    monkeypatch.setattr(sys, "platform", "win32")
    spec = importlib.util.spec_from_file_location(
        "tamga_file_backend_as_windows", file_backend.__file__
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module, calls, opened


def test_the_windows_open_asks_for_the_entry_itself_and_shares_it_fully(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module, calls, opened = _windows_variant(monkeypatch, 1234)

    fd = module._open_windows("C:\\state\\offline-state.lock", os.O_RDWR | os.O_CREAT)

    path, access, share, security, disposition, attributes, template = calls[0]
    assert path == "C:\\state\\offline-state.lock"
    assert access == 0x80000000 | 0x40000000  # read and write
    assert share == 0x7  # a rename over an open file is allowed
    assert security is None and template is None
    assert disposition == 4  # open or create
    assert attributes & 0x00200000  # FILE_FLAG_OPEN_REPARSE_POINT: never follow
    assert opened == [(1234, os.O_RDONLY)]
    assert fd == 99


def test_the_windows_open_of_a_reader_asks_for_read_access_of_an_existing_file(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module, calls, _ = _windows_variant(monkeypatch, 1234)

    module._open_windows("C:\\state\\offline-state.bin", os.O_RDONLY)

    _, access, _, _, disposition, _, _ = calls[0]
    assert access == 0x80000000
    assert disposition == 3  # open existing only


@pytest.mark.parametrize("invalid", ["none", "invalid_handle_value"])
def test_the_windows_open_raises_what_the_system_reports_for_an_invalid_handle(
    monkeypatch: pytest.MonkeyPatch, invalid: str
) -> None:
    import ctypes.wintypes as wt

    handle = None if invalid == "none" else wt.HANDLE(-1).value
    module, _, _ = _windows_variant(monkeypatch, handle)

    with pytest.raises(FileNotFoundError):
        module._open_windows("C:\\state\\offline-state.bin", os.O_RDONLY)


# --- A30b: an open error says "tampered" only once the entry is known not to be a regular file --


@pytest.mark.parametrize(
    "code",
    [errno.ENXIO, errno.ENODEV, errno.EOPNOTSUPP, errno.EIO, errno.EACCES, errno.EISDIR],
)
def test_a_regular_state_file_that_fails_to_open_is_a_backend_error_not_tampering(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    from tests.offline_flow import Flow

    flow = Flow()
    backend = FileStateBackend(tmp_path)
    activator = flow.activator(state=backend)
    flow.activate(activator)
    stored = Path(backend.path).read_bytes()

    def flaky(*_args: Any, **_kwargs: Any) -> int:
        raise OSError(code, "a flaky network or FUSE mount")

    monkeypatch.setattr(file_backend, "_open_unfollowed", flaky)

    with pytest.raises(StateBackendError):
        backend.load()
    with pytest.raises(StateBackendError):
        activator.create_request(RequestKind.ACTIVATE)  # recovery must not start
    monkeypatch.undo()

    assert Path(backend.path).read_bytes() == stored
    assert activator.verify_installed().bundle.jti
