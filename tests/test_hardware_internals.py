"""Small cross-platform checks of helpers the vectors only reach indirectly."""

from __future__ import annotations

import sys

import pytest

from tamga.fingerprint import Source, SourceFailure, Strength
from tamga.fingerprint.hardware import detector, normalise
from tamga.fingerprint.hardware.model import ReadFailure, failure_from_oserror


def test_enum_str_is_the_wire_label() -> None:
    assert str(Source.PERMANENT_MAC) == "permanent-mac"
    assert str(Strength.HARDWARE_WEAK) == "hardware-weak"
    assert str(SourceFailure.MISSING) == "missing"


def test_oserror_maps_to_exactly_one_reason() -> None:
    assert failure_from_oserror(PermissionError()).reason is SourceFailure.PERMISSION_DENIED
    assert failure_from_oserror(FileNotFoundError()).reason is SourceFailure.MISSING
    other = failure_from_oserror(OSError(5, "boom"))
    assert (other.reason, other.os_error) == (SourceFailure.IO_ERROR, 5)
    assert str(other) == "io-error", "the message is the reason code, never a path"
    assert isinstance(other, ReadFailure)


def test_zero_and_broadcast_macs_are_unusable() -> None:
    assert normalise.is_unusable_mac("00:00:00:00:00:00")
    assert normalise.is_unusable_mac("ff:ff:ff:ff:ff:ff")
    assert not normalise.is_unusable_mac("52:54:00:12:34:56")


@pytest.mark.parametrize(
    ("platform", "expected"),
    [
        ("win32", "windows"),
        ("darwin", "macos"),
        ("linux", "linux"),
        ("linux2", "linux"),
        ("freebsd14", "other"),
        ("emscripten", "other"),
    ],
)
def test_platform_names(monkeypatch: pytest.MonkeyPatch, platform: str, expected: str) -> None:
    monkeypatch.setattr(sys, "platform", platform)
    assert detector._current_platform() == expected


@pytest.mark.parametrize("name", ["windows", "macos", "linux", "other"])
def test_a_reader_exists_for_every_supported_platform_name(name: str) -> None:
    assert callable(detector._real_reader(name))
