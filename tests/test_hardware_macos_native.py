"""The macOS reader's IOKit logic with fake frameworks, including the release bookkeeping.

The live reads run in ``test_hardware_macos_reader`` and the macOS smoke job. These drive the
failure paths a healthy Mac never takes, and assert that every created object is released.
"""

from __future__ import annotations

import ctypes
import sys
from typing import Any

import pytest

from tamga.fingerprint.hardware import macos
from tamga.fingerprint.hardware.model import ReadFailure, SourceFailure

pytestmark = pytest.mark.skipif(sys.platform != "darwin", reason="IOKit")

STRING_TYPE = 7


class _Fn:
    """A callable that accepts the ctypes ``argtypes``/``restype`` the reader assigns."""

    def __init__(self, func: Any) -> None:
        self._func = func
        self.argtypes: Any = None
        self.restype: Any = None

    def __call__(self, *args: Any) -> Any:
        return self._func(*args)


class _Frameworks:
    def __init__(
        self,
        *,
        matching: int | None = 100,
        service: int = 5,
        key: int | None = 200,
        prop: int | None = 300,
        type_id: int = STRING_TYPE,
        text: bytes | None = b"VALUE",
    ) -> None:
        self.released_cf: list[int] = []
        self.released_io: list[int] = []
        self.created_key = key
        self.text = text
        self.type_id = type_id

        class IOKit:
            IOServiceMatching = _Fn(lambda name: matching)
            IOServiceGetMatchingService = _Fn(lambda port, d: service)
            IORegistryEntryCreateCFProperty = _Fn(lambda svc, k, alloc, opts: prop)
            IOObjectRelease = _Fn(lambda obj: self.released_io.append(obj) or 0)

        def get_cstring(value: int, out: Any, size: int, encoding: int) -> int:
            if self.text is None:
                return 0
            ctypes.memmove(out, self.text + b"\x00", len(self.text) + 1)
            return 1

        class CF:
            CFStringCreateWithCString = _Fn(lambda alloc, s, enc: key)
            CFGetTypeID = _Fn(lambda value: type_id)
            CFStringGetTypeID = _Fn(lambda: STRING_TYPE)
            CFStringGetCString = _Fn(get_cstring)
            CFRelease = _Fn(lambda value: self.released_cf.append(value))

        self.pair = (IOKit, CF)


def _install(monkeypatch: pytest.MonkeyPatch, frameworks: _Frameworks) -> None:
    monkeypatch.setattr(macos, "_frameworks", lambda: frameworks.pair)


def test_a_healthy_read_returns_the_string_and_releases_everything(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    frameworks = _Frameworks()
    _install(monkeypatch, frameworks)

    assert macos.read_platform_uuid() == "VALUE"
    assert frameworks.released_io == [5]
    assert sorted(frameworks.released_cf) == [200, 300]


@pytest.mark.parametrize(
    ("kwargs", "reason", "released_io", "released_cf"),
    [
        ({"matching": None}, SourceFailure.IO_ERROR, [], []),
        ({"service": 0}, SourceFailure.MISSING, [], []),
        ({"key": None}, SourceFailure.IO_ERROR, [5], []),
        ({"prop": None}, SourceFailure.MISSING, [5], [200]),
        ({"type_id": 99}, SourceFailure.MISSING, [5], [200, 300]),
        ({"text": None}, SourceFailure.MISSING, [5], [200, 300]),
        ({"text": b"\xff\xfe"}, SourceFailure.MISSING, [5], [200, 300]),
    ],
    ids=[
        "no-matching",
        "no-service",
        "no-key",
        "no-property",
        "not-a-string",
        "no-cstring",
        "bad-utf8",
    ],
)
def test_every_failure_maps_to_one_reason_and_leaks_nothing(
    monkeypatch: pytest.MonkeyPatch,
    kwargs: dict[str, Any],
    reason: SourceFailure,
    released_io: list[int],
    released_cf: list[int],
) -> None:
    frameworks = _Frameworks(**kwargs)
    _install(monkeypatch, frameworks)

    with pytest.raises(ReadFailure) as excinfo:
        macos.read_platform_serial()

    assert excinfo.value.reason is reason
    assert frameworks.released_io == released_io
    assert sorted(frameworks.released_cf) == released_cf


def test_a_framework_that_cannot_be_loaded_is_an_io_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken() -> Any:
        raise OSError(2, "no such framework")

    monkeypatch.setattr(macos, "_frameworks", broken)
    with pytest.raises(ReadFailure) as excinfo:
        macos.read_platform_uuid()
    assert excinfo.value.reason is SourceFailure.IO_ERROR
    assert excinfo.value.os_error == 2
