"""Edge branches of the offline module that the flow tests do not reach."""

from __future__ import annotations

import errno
import os
import sys
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from cryptography.exceptions import InvalidTag

from tamga.checkout.errors import LicenseMismatch
from tamga.offline import (
    OfflineBundleInvalid,
    OfflineConfigError,
    OfflineNoPendingRequest,
    OfflineState,
    RequestKind,
    StateBackendError,
    StateMissing,
    StateTampered,
)
from tamga.offline import activator as activator_module
from tamga.offline import config as config_module
from tamga.offline import file_backend as backend_module
from tamga.offline.config import normalize_page_base_url
from tamga.offline.file_backend import STATE_FILE_NAME, FileStateBackend
from tamga.offline.request import InvalidOfflineRequest, check_text
from tamga.offline.state import Pending
from tests.offline_flow import T0, Flow, edited_bundle


def test_states_and_kinds_print_their_wire_spelling() -> None:
    assert str(OfflineState.INSTALLED) == "installed"
    assert str(RequestKind.RENEW) == "renew"


def test_the_default_clock_is_the_system_time() -> None:
    import time

    assert abs(config_module._system_clock() - time.time()) < 5


def test_a_page_url_that_is_not_text_is_a_config_error() -> None:
    with pytest.raises(OfflineConfigError):
        normalize_page_base_url(5)  # type: ignore[arg-type]
    assert normalize_page_base_url("https://c.example///") == "https://c.example"


def test_free_text_with_a_lone_surrogate_is_refused_without_a_stray_error() -> None:
    with pytest.raises(InvalidOfflineRequest):
        check_text("a\ud800", 10, "name")
    with pytest.raises(InvalidOfflineRequest):
        check_text(5, 10, "name")


def test_a_pair_verifier_that_cannot_decrypt_is_the_opaque_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    flow = Flow()
    activator = flow.activator()
    request = activator.create_request(RequestKind.ACTIVATE)
    bundle = flow.bundle_for(request)

    def broken(*_args: Any, **_kwargs: Any) -> None:
        raise InvalidTag

    monkeypatch.setattr(activator_module, "verify_license_and_machine", broken)

    with pytest.raises(OfflineBundleInvalid):
        activator.import_bundle(bundle)


def test_a_licence_file_for_another_licence_than_the_configured_one_is_refused() -> None:
    other = "018f2f3a-0000-7000-8000-0000000000f1"
    flow = Flow(license_id=other)
    activator = flow.activator()
    request = activator.create_request(RequestKind.ACTIVATE)
    bundle = edited_bundle(
        flow, request, lambda p: p["data"]["attributes"].update(license_id=other)
    )

    with pytest.raises(LicenseMismatch):
        activator.import_bundle(bundle)


def test_a_pending_renewal_with_nothing_installed_is_no_pending_request() -> None:
    flow = Flow()
    activator = flow.activator()
    flow.activate(activator)
    request = activator.create_request(RequestKind.RENEW)
    bundle = flow.bundle_for(request, iat=T0 + 10)
    record = flow.record()
    flow.inject(replace(record, installed=None))
    flow.clock.now = T0 + 10

    with pytest.raises(OfflineNoPendingRequest):
        activator.import_bundle(bundle)


def test_a_pending_activation_survives_an_unrelated_clear_of_receipts() -> None:
    flow = Flow()
    activator = flow.activator()
    request = activator.create_request(RequestKind.ACTIVATE)

    activator.clear_deactivation_receipt("none")

    assert activator.pending_request() == request
    assert isinstance(flow.record().pending, Pending)


def test_the_directory_sync_is_skipped_on_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "win32")

    backend_module._sync_directory("/definitely/not/a/directory")


def _deny_open(monkeypatch: pytest.MonkeyPatch, path: str, code: int) -> None:
    real = os.open

    def deny(target: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        if str(target) == path:
            raise OSError(code, "refused")
        return real(target, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", deny)


def test_a_refused_open_whose_classification_also_fails_is_a_backend_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = FileStateBackend(tmp_path)
    _deny_open(monkeypatch, backend.path, errno.EACCES)

    def denied(_path: Any) -> None:
        raise PermissionError(errno.EACCES, "denied")

    monkeypatch.setattr(os, "lstat", denied)

    with pytest.raises(StateBackendError):
        backend.load()


def test_a_directory_that_cannot_be_opened_is_tampering_as_on_windows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = FileStateBackend(tmp_path)
    (tmp_path / STATE_FILE_NAME).mkdir()
    _deny_open(monkeypatch, backend.path, errno.EACCES)

    with pytest.raises(StateTampered):
        backend.load()


def test_a_plain_file_that_cannot_be_opened_is_a_backend_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = FileStateBackend(tmp_path)
    backend.store(b"x")
    _deny_open(monkeypatch, backend.path, errno.EACCES)

    with pytest.raises(StateBackendError):
        backend.load()


@pytest.mark.skipif(sys.platform == "win32", reason="needs symlinks")
def test_a_link_is_refused_up_front_where_the_platform_cannot_refuse_it_on_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "elsewhere").write_bytes(b"x")
    (tmp_path / STATE_FILE_NAME).symlink_to(tmp_path / "elsewhere")
    monkeypatch.setattr(backend_module, "_NO_FOLLOW", 0)

    with pytest.raises(StateTampered):
        FileStateBackend(tmp_path).load()


def test_a_state_file_that_cannot_be_opened_is_a_backend_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = FileStateBackend(tmp_path)
    backend.store(b"x")
    real = os.open

    def deny(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        if str(path) == backend.path:
            raise PermissionError(errno.EACCES, "denied")
        return real(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", deny)

    with pytest.raises(StateBackendError):
        backend.load()


def test_a_state_file_that_fails_while_being_read_is_a_backend_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = FileStateBackend(tmp_path)
    backend.store(b"x")

    def broken(_fd: int, _mode: str, **_kwargs: Any) -> Any:
        raise OSError(errno.EIO, "io")

    monkeypatch.setattr(os, "fdopen", broken)

    with pytest.raises(StateBackendError):
        backend.load()


def test_a_symlink_loop_error_on_open_is_tampering(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = FileStateBackend(tmp_path)
    backend.store(b"x")
    real = os.open

    def loop(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        if str(path) == backend.path:
            raise OSError(errno.ELOOP, "too many levels of symbolic links")
        return real(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", loop)

    with pytest.raises(StateTampered):
        backend.load()


def test_a_temp_file_whose_write_fails_is_removed_and_the_descriptor_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(_fd: int, _mode: str) -> Any:
        raise OSError(errno.EIO, "io")

    monkeypatch.setattr(os, "fdopen", broken)

    with pytest.raises(StateBackendError):
        FileStateBackend(tmp_path).store(b"data")

    assert list(tmp_path.iterdir()) == []


def test_a_temp_entry_that_vanishes_during_the_sweep_is_ignored(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / ".state-gone.tmp").write_bytes(b"x")

    class Vanishing:
        def __init__(self, entry: os.DirEntry[str]) -> None:
            self.name, self.path = entry.name, entry.path

        def stat(self, *, follow_symlinks: bool = True) -> Any:
            raise FileNotFoundError

    real_scandir = os.scandir

    class Scan:
        def __init__(self, path: Any) -> None:
            self._inner = real_scandir(path)

        def __enter__(self) -> list[Vanishing]:
            return [Vanishing(e) for e in self._inner.__enter__()]

        def __exit__(self, *exc: Any) -> None:
            self._inner.__exit__(*exc)

    monkeypatch.setattr(os, "scandir", Scan)
    backend = FileStateBackend(tmp_path)

    backend.store(b"data")

    assert backend.load() == b"data"


def test_a_directory_made_by_a_concurrent_writer_is_accepted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "a" / "b"
    real_mkdir = os.mkdir

    def racing(path: Any, mode: int = 0o777) -> None:
        real_mkdir(path, mode)
        raise FileExistsError(errno.EEXIST, "exists")

    monkeypatch.setattr(os, "mkdir", racing)

    FileStateBackend(target).store(b"data")

    assert FileStateBackend(target).load() == b"data"


def test_a_directory_that_cannot_be_listed_does_not_stop_the_sweep_or_the_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = FileStateBackend(tmp_path)
    backend.store(b"first")

    def refuse(_path: Any) -> Any:
        raise PermissionError(errno.EACCES, "denied")

    monkeypatch.setattr(os, "scandir", refuse)
    backend.store(b"second")

    assert backend.load() == b"second"


def test_a25_the_three_no_state_cases_answer_their_own_codes() -> None:
    flow = Flow()
    activator = flow.activator()
    bundle = flow.bundle_for(Flow(key=flow.key).activator().create_request(RequestKind.ACTIVATE))

    with pytest.raises(OfflineNoPendingRequest) as no_record:
        activator.import_bundle(bundle)
    with pytest.raises(StateMissing) as no_renewal:
        activator.create_request(RequestKind.RENEW)
    with pytest.raises(StateMissing) as no_install:
        activator.verify_installed()

    assert no_record.value.code == "OFFLINE_NO_PENDING_REQUEST"
    assert no_renewal.value.code == "STATE_MISSING"
    assert no_install.value.code == "STATE_MISSING"
