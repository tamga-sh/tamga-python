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


# --- registry strings, metadata shape -----------------------------------------------------


def test_reg_sz_decoding_strips_one_terminator_and_keeps_everything_else() -> None:
    from tamga.fingerprint.hardware import windows

    assert windows.decode_reg_sz("abc\x00".encode("utf-16-le")) == b"abc"
    assert windows.decode_reg_sz("abc".encode("utf-16-le")) == b"abc"
    assert windows.decode_reg_sz(b"") == b""
    # An embedded NUL survives, so the byte check rejects the value instead of the OS call
    # silently hashing the part before it.
    embedded = windows.decode_reg_sz("abc\x00def\x00".encode("utf-16-le"))
    assert embedded == b"abc\x00def"
    assert normalise.machine_id(embedded) is None
    # A lone surrogate becomes non-ASCII bytes (missing), never a UnicodeError.
    surrogate = windows.decode_reg_sz(b"a\x00\x00\xd8\x00\x00")
    assert normalise.machine_id(surrogate) is None
    # An odd trailing byte is dropped by the UTF-16 decoder, not raised.
    assert normalise.machine_id(windows.decode_reg_sz(b"a\x00b")) == "a"


@pytest.mark.parametrize("bad", ["my fingerprint notes", ["fingerprint"], [1], 0, 5, [], "", b""])
def test_non_object_metadata_is_a_clear_usage_error(bad: object) -> None:
    from tamga.fingerprint import InvalidMetadataError, activation_metadata

    with pytest.raises(InvalidMetadataError, match="metadata"):
        activation_metadata("custom", bad)


def test_invalid_metadata_error_is_a_value_error_and_not_the_reserved_key_error() -> None:
    from tamga.fingerprint import InvalidMetadataError, ReservedMetadataKeyError

    assert issubclass(InvalidMetadataError, ValueError)
    assert not issubclass(InvalidMetadataError, ReservedMetadataKeyError)
