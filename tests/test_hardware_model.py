"""Redaction and wire strings of the hardware fingerprint result and error types."""

from __future__ import annotations

import pytest

from tamga.fingerprint import (
    DetectError,
    HardwareFingerprint,
    InvalidNamespaceError,
    InvalidOptionsError,
    NoUsableSourceError,
    Source,
    SourceAttempt,
    SourceFailure,
    Strength,
)

HEX = "cd" * 32


def test_wire_strings_are_stable() -> None:
    assert {s.value for s in Source} == {
        "smbios-system-uuid",
        "smbios-serial",
        "platform-uuid",
        "boot-disk-serial",
        "permanent-mac",
        "os-machine-id",
    }
    assert {s.value for s in Strength} == {"hardware", "hardware-weak", "os-install"}
    assert {s.value for s in SourceFailure} == {
        "not-on-this-platform",
        "permission-denied",
        "missing",
        "placeholder",
        "io-error",
    }


@pytest.mark.parametrize(
    ("source", "strength"),
    [
        (Source.SMBIOS_SYSTEM_UUID, Strength.HARDWARE),
        (Source.SMBIOS_SERIAL, Strength.HARDWARE),
        (Source.PLATFORM_UUID, Strength.HARDWARE),
        (Source.BOOT_DISK_SERIAL, Strength.HARDWARE),
        (Source.PERMANENT_MAC, Strength.HARDWARE_WEAK),
        (Source.OS_MACHINE_ID, Strength.OS_INSTALL),
    ],
)
def test_each_source_has_its_contract_strength(source: Source, strength: Strength) -> None:
    assert source.strength is strength


def test_repr_shows_source_and_strength_and_not_the_value() -> None:
    result = HardwareFingerprint(
        value=HEX, source=Source.PERMANENT_MAC, strength=Strength.HARDWARE_WEAK
    )

    text = repr(result)

    assert "permanent-mac" in text
    assert "hardware-weak" in text
    assert HEX not in text
    assert HEX not in str(result)
    assert HEX not in f"{result!s} {result!r} {result}"


def test_metadata_fragment_shape() -> None:
    result = HardwareFingerprint(value=HEX, source=Source.PLATFORM_UUID, strength=Strength.HARDWARE)

    assert result.metadata() == {
        "fingerprint": {"scheme": "tamga-hw-v1", "source": "platform-uuid", "strength": "hardware"}
    }


def test_no_usable_source_lists_every_attempt_without_values() -> None:
    error = NoUsableSourceError(
        (
            SourceAttempt(Source.BOOT_DISK_SERIAL, SourceFailure.MISSING),
            SourceAttempt(Source.PERMANENT_MAC, SourceFailure.IO_ERROR, os_error=5),
        )
    )

    message = str(error)

    assert "boot-disk-serial: missing" in message
    assert "permanent-mac: io-error (os error 5)" in message
    assert isinstance(error, DetectError)
    assert [a.source for a in error.attempts] == [Source.BOOT_DISK_SERIAL, Source.PERMANENT_MAC]


def test_no_usable_source_without_attempts_names_the_platform_reason() -> None:
    assert "not-on-this-platform" in str(NoUsableSourceError(()))


def test_invalid_options_is_a_detect_error_and_a_value_error() -> None:
    error = InvalidOptionsError("sources must not be empty")
    assert isinstance(error, DetectError)
    assert isinstance(error, ValueError)


def test_invalid_namespace_is_a_detect_error_and_a_value_error() -> None:
    error = InvalidNamespaceError("namespace must be a lowercase hyphenated UUID")
    assert isinstance(error, DetectError)
    assert isinstance(error, ValueError)
