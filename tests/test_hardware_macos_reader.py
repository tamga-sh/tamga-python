"""The macOS IOKit reader. The live checks run only on a macOS runner."""

from __future__ import annotations

import sys

import pytest

from tamga.fingerprint.hardware import macos
from tamga.fingerprint.hardware.model import ReadFailure, SourceFailure


@pytest.mark.skipif(sys.platform == "darwin", reason="stubs exist only off macOS")
def test_readers_off_macos_report_not_on_this_platform() -> None:
    for reader in (macos.read_platform_uuid, macos.read_platform_serial):
        with pytest.raises(ReadFailure) as excinfo:
            reader()
        assert excinfo.value.reason is SourceFailure.NOT_ON_THIS_PLATFORM


@pytest.mark.skipif(sys.platform != "darwin", reason="needs IOKit")
def test_platform_uuid_is_a_stable_non_empty_string() -> None:
    first = macos.read_platform_uuid()
    second = macos.read_platform_uuid()

    assert isinstance(first, bytes)
    assert first.strip() != b""
    assert first == second


@pytest.mark.skipif(sys.platform != "darwin", reason="needs IOKit")
def test_platform_serial_is_a_string_or_a_reasoned_failure() -> None:
    try:
        serial = macos.read_platform_serial()
    except ReadFailure as failure:
        assert failure.reason in (SourceFailure.MISSING, SourceFailure.IO_ERROR)
    else:
        assert isinstance(serial, bytes)
        assert serial.strip() != b""
