"""Pin and platform handling of the Detector beyond what the shared vectors name."""

from __future__ import annotations

from typing import Any

import pytest

from tamga.fingerprint import InvalidOptionsError, NoUsableSourceError, Source, SourceFailure
from tamga.fingerprint.hardware import detector, fallback, readers
from tamga.fingerprint.hardware.model import ReadFailure

ACCOUNT = "3f2b8c1e-9d4a-4e6f-a1b2-c3d4e5f60718"


def _always(value: str) -> Any:
    return lambda key: value


@pytest.mark.parametrize("pin", ["boot-disk-serial", b"boot-disk-serial", 7, [7], [None]])
def test_pins_of_the_wrong_shape_are_invalid_options(pin: Any) -> None:
    with pytest.raises(InvalidOptionsError):
        detector.run_detection(detector.platform_spec("linux"), _always("x"), ACCOUNT, sources=pin)


def test_a_pin_may_mix_enum_members_and_labels_in_a_tuple() -> None:
    result = detector.run_detection(
        detector.platform_spec("linux"),
        _always("SERIAL-1"),
        ACCOUNT,
        sources=(Source.PERMANENT_MAC, "boot-disk-serial"),
    )
    assert result.source is Source.PERMANENT_MAC


def test_a_pinned_source_missing_on_the_platform_is_reported_not_raised_as_options() -> None:
    with pytest.raises(NoUsableSourceError) as excinfo:
        detector.run_detection(
            detector.platform_spec("linux"), _always("x"), ACCOUNT, sources=[Source.PLATFORM_UUID]
        )
    assert [(a.source, a.reason) for a in excinfo.value.attempts] == [
        (Source.PLATFORM_UUID, SourceFailure.NOT_ON_THIS_PLATFORM)
    ]


def test_io_error_keeps_its_os_error_number() -> None:
    def read(key: str) -> str:
        raise ReadFailure(SourceFailure.IO_ERROR, 5)

    with pytest.raises(NoUsableSourceError) as excinfo:
        detector.run_detection(
            detector.platform_spec("linux"), read, ACCOUNT, sources=[Source.BOOT_DISK_SERIAL]
        )
    assert "io-error (os error 5)" in str(excinfo.value)


def test_unsupported_reader_reports_every_source_as_not_on_this_platform() -> None:
    read = readers.unsupported_reader()
    with pytest.raises(ReadFailure) as excinfo:
        read("boot-disk-serial")
    assert excinfo.value.reason is SourceFailure.NOT_ON_THIS_PLATFORM


@pytest.mark.parametrize(
    "make", [readers.linux_reader, readers.windows_reader, readers.macos_reader]
)
def test_every_reader_refuses_an_unknown_key(make: Any) -> None:
    with pytest.raises(ReadFailure) as excinfo:
        make()("no-such-key")
    assert excinfo.value.reason is SourceFailure.NOT_ON_THIS_PLATFORM


def test_require_passes_values_and_raises_reasons() -> None:
    assert readers.require("value") == "value"
    with pytest.raises(ReadFailure) as excinfo:
        readers.require(SourceFailure.PLACEHOLDER)
    assert excinfo.value.reason is SourceFailure.PLACEHOLDER


def test_resolve_raises_the_first_existing_failure_and_missing_for_none() -> None:
    first = ReadFailure(SourceFailure.PERMISSION_DENIED)
    with pytest.raises(ReadFailure) as excinfo:
        fallback.resolve([first, ReadFailure(SourceFailure.MISSING)])
    assert excinfo.value is first
    with pytest.raises(ReadFailure) as empty:
        fallback.resolve([])
    assert empty.value.reason is SourceFailure.MISSING
    assert fallback.resolve([ReadFailure(SourceFailure.MISSING), "later"]) == "later"
