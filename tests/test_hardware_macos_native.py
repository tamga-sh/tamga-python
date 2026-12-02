"""The macOS reader's IOKit logic with fake frameworks, including the release bookkeeping.

The live reads run in ``test_hardware_macos_reader`` and the macOS smoke job. These drive the
failure paths a healthy Mac never takes, assert that every created object is released, that the
buffer holding a value is zeroed, and that an embedded NUL reaches the byte check.
"""

from __future__ import annotations

import ctypes
import sys
from typing import Any

import pytest

from tamga.fingerprint.hardware import macos, normalise, readers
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
        text: bytes = b"VALUE",
        converted: int | None = None,
    ) -> None:
        self.released_cf: list[int] = []
        self.released_io: list[int] = []
        self.out_buffers: list[Any] = []
        chars = len(text.decode("utf-8", errors="replace"))

        class IOKit:
            IOServiceMatching = _Fn(lambda name: matching)
            IOServiceGetMatchingService = _Fn(lambda port, d: service)
            IORegistryEntryCreateCFProperty = _Fn(lambda svc, k, alloc, opts: prop)
            IOObjectRelease = _Fn(lambda obj: self.released_io.append(obj) or 0)

        def get_bytes(
            value: int, cf_range: Any, enc: int, loss: int, ext: int, out: Any, cap: int, used: Any
        ) -> int:
            assert cf_range.location == 0
            assert loss == 0, "an unconvertible character must stop the conversion"
            self.out_buffers.append(out)
            ctypes.memmove(out, text, len(text))
            used._obj.value = len(text)
            return chars if converted is None else converted

        class CF:
            CFStringCreateWithCString = _Fn(lambda alloc, s, enc: key)
            CFGetTypeID = _Fn(lambda value: type_id)
            CFStringGetTypeID = _Fn(lambda: STRING_TYPE)
            CFStringGetLength = _Fn(lambda value: chars)
            CFStringGetBytes = _Fn(get_bytes)
            CFRelease = _Fn(lambda value: self.released_cf.append(value))

        self.pair = (IOKit, CF)


def _install(monkeypatch: pytest.MonkeyPatch, frameworks: _Frameworks) -> None:
    monkeypatch.setattr(macos, "_frameworks", lambda: frameworks.pair)


def test_a_healthy_read_returns_the_bytes_and_releases_everything(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    frameworks = _Frameworks()
    _install(monkeypatch, frameworks)

    assert macos.read_platform_uuid() == b"VALUE"
    assert frameworks.released_io == [5]
    assert sorted(frameworks.released_cf) == [200, 300]


def test_the_buffer_that_held_the_value_is_zeroed_afterwards(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    frameworks = _Frameworks(text=b"SECRET-SERIAL")
    _install(monkeypatch, frameworks)

    assert macos.read_platform_serial() == b"SECRET-SERIAL"

    (out,) = frameworks.out_buffers
    assert out.raw == bytes(len(out.raw)), "the C buffer is wiped once the bytes are copied out"


def test_an_embedded_nul_reaches_the_byte_check_instead_of_being_truncated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install(monkeypatch, _Frameworks(text=b"abc\x00def"))

    raw = macos.read_platform_serial()

    assert raw == b"abc\x00def"
    assert normalise.serial(raw) is None
    with pytest.raises(ReadFailure) as excinfo:
        readers.macos_reader()("smbios-serial")
    assert excinfo.value.reason is SourceFailure.MISSING


@pytest.mark.parametrize(
    ("kwargs", "reason", "released_io", "released_cf"),
    [
        ({"matching": None}, SourceFailure.IO_ERROR, [], []),
        ({"service": 0}, SourceFailure.MISSING, [], []),
        ({"key": None}, SourceFailure.IO_ERROR, [5], []),
        ({"prop": None}, SourceFailure.MISSING, [5], [200]),
        ({"type_id": 99}, SourceFailure.MISSING, [5], [200, 300]),
        ({"converted": 2}, SourceFailure.MISSING, [5], [200, 300]),
    ],
    ids=["no-matching", "no-service", "no-key", "no-property", "not-a-string", "unconvertible"],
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
    for out in frameworks.out_buffers:
        assert out.raw == bytes(len(out.raw))


def test_a_framework_that_cannot_be_loaded_is_an_io_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken() -> Any:
        raise OSError(2, "no such framework")

    monkeypatch.setattr(macos, "_frameworks", broken)
    with pytest.raises(ReadFailure) as excinfo:
        macos.read_platform_uuid()
    assert excinfo.value.reason is SourceFailure.IO_ERROR
    assert excinfo.value.os_error == 2


def test_failures_never_carry_the_raw_value(monkeypatch: pytest.MonkeyPatch) -> None:
    import traceback

    # A serial with a control byte is unusable; neither the exception, its chain nor its
    # traceback text may repeat it.
    _install(monkeypatch, _Frameworks(text=b"SECRET-MAC-9\x01"))

    with pytest.raises(ReadFailure) as excinfo:
        readers.macos_reader()("smbios-serial")

    rendered = "".join(traceback.format_exception(excinfo.value)) + repr(excinfo.value)
    assert "SECRET-MAC-9" not in rendered
    assert excinfo.value.reason is SourceFailure.MISSING
    assert excinfo.value.__cause__ is None
