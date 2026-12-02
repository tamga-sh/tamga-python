"""Pure buffer parsers of the Windows reader: bounds-checked on arbitrary bytes.

These run on every OS. The native calls that fill the buffers are exercised only
by the Windows smoke job.
"""

from __future__ import annotations

import contextlib
import random
import struct

import pytest

from tamga.fingerprint.hardware import windows
from tamga.fingerprint.hardware.model import ReadFailure, SourceFailure

ITERATIONS = 3000


def _extents(*disk_numbers: int) -> bytes:
    body = struct.pack("<I4x", len(disk_numbers))
    for number in disk_numbers:
        body += struct.pack("<I4xQQ", number, 0, 1 << 30)
    return body


def _descriptor(serial: bytes | None, *, offset: int | None = None, size: int = 0) -> bytes:
    header = bytearray(36)
    struct.pack_into("<I", header, 4, size)
    tail = b""
    if serial is not None:
        tail = serial + b"\x00"
        struct.pack_into("<I", header, 24, len(header) if offset is None else offset)
    return bytes(header) + tail


def test_disk_extents_returns_the_lowest_disk_number() -> None:
    assert windows.parse_disk_extents(_extents(3, 1, 2)) == 1
    assert windows.parse_disk_extents(_extents(0)) == 0


@pytest.mark.parametrize(
    "buf",
    [b"", b"\x01\x00\x00", _extents()[:8], struct.pack("<I4x", 2) + b"\x00" * 24],
)
def test_disk_extents_reports_missing_for_short_or_empty_buffers(buf: bytes) -> None:
    with pytest.raises(ReadFailure) as excinfo:
        windows.parse_disk_extents(buf)
    assert excinfo.value.reason is SourceFailure.MISSING


def test_disk_extents_rejects_an_absurd_count() -> None:
    with pytest.raises(ReadFailure):
        windows.parse_disk_extents(struct.pack("<I4x", 0xFFFFFFFF))


def test_descriptor_serial_is_returned_exactly_as_the_driver_gave_it() -> None:
    # A byte-pair-swapped ATA string must not be "fixed".
    assert windows.parse_storage_descriptor_serial(_descriptor(b"WD-WCC4N1234567")) == (
        b"WD-WCC4N1234567"
    )
    assert windows.parse_storage_descriptor_serial(_descriptor(b"DW-CWC4N1234567")) == (
        b"DW-CWC4N1234567"
    )


@pytest.mark.parametrize(
    "buf",
    [
        b"",
        b"\x00" * 31,
        _descriptor(None),
        _descriptor(b"S", offset=4096),
        _descriptor(b"S", offset=0xFFFFFFFF),
        bytes(36) + b"unterminated",
    ],
)
def test_descriptor_serial_missing_never_raises_anything_else(buf: bytes) -> None:
    if buf.endswith(b"unterminated"):
        buf = buf[:24] + struct.pack("<I", 36) + buf[28:]
    with pytest.raises(ReadFailure) as excinfo:
        windows.parse_storage_descriptor_serial(buf)
    assert excinfo.value.reason is SourceFailure.MISSING


def test_descriptor_total_size_is_bounded() -> None:
    assert windows.descriptor_total_size(_descriptor(None, size=128)) == 128
    with pytest.raises(ReadFailure):
        windows.descriptor_total_size(_descriptor(None, size=0xFFFFFFFF))
    with pytest.raises(ReadFailure):
        windows.descriptor_total_size(b"\x00\x00")


def test_mac_formatting() -> None:
    assert windows.format_mac(bytes([0xAA, 0x0B, 0xCC, 0x0D, 0xEE, 0xFF])) == "aa:0b:cc:0d:ee:ff"


def test_adapter_choice_sorts_by_adapter_name_not_by_position() -> None:
    mac_a = bytes([2, 0, 0, 0, 0, 1])
    mac_b = bytes([2, 0, 0, 0, 0, 2])
    rows = [
        (b"{B0000000-0000-0000-0000-000000000000}", 6, mac_b),
        (b"{A0000000-0000-0000-0000-000000000000}", 71, mac_a),
    ]

    assert windows.pick_adapter_mac(rows) == mac_a
    assert windows.pick_adapter_mac(list(reversed(rows))) == mac_a


def test_adapter_choice_skips_other_types_and_empty_addresses() -> None:
    wanted = bytes([2, 0, 0, 0, 0, 9])
    rows = [
        (b"{00000000-0000-0000-0000-000000000001}", 24, bytes([1] * 6)),  # software loopback
        (b"{00000000-0000-0000-0000-000000000002}", 131, bytes([2] * 6)),  # tunnel
        (b"{00000000-0000-0000-0000-000000000003}", 6, b""),  # empty address
        (b"{00000000-0000-0000-0000-000000000004}", 6, wanted),
    ]

    assert windows.pick_adapter_mac(rows) == wanted


def test_adapter_choice_skips_all_zero_and_broadcast_addresses() -> None:
    wanted = bytes([2, 0, 0, 0, 0, 9])
    rows = [
        (b"{00000000-0000-0000-0000-000000000001}", 6, bytes(6)),
        (b"{00000000-0000-0000-0000-000000000002}", 6, b"\xff" * 6),
        (b"{00000000-0000-0000-0000-000000000003}", 71, wanted),
    ]

    assert windows.pick_adapter_mac(rows) == wanted


def test_adapter_choice_without_candidates_is_missing() -> None:
    with pytest.raises(ReadFailure) as excinfo:
        windows.pick_adapter_mac([(b"{x}", 24, bytes(6))])
    assert excinfo.value.reason is SourceFailure.MISSING


def test_parsers_survive_arbitrary_bytes() -> None:
    rng = random.Random(0xC0FFEE)
    for _ in range(ITERATIONS):
        blob = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 160)))
        for parse in (
            windows.parse_disk_extents,
            windows.parse_storage_descriptor_serial,
            windows.descriptor_total_size,
        ):
            with contextlib.suppress(ReadFailure):
                parse(blob)


def test_parsers_survive_mutated_valid_buffers() -> None:
    rng = random.Random(7)
    seeds = [_extents(1, 2), _descriptor(b"SERIAL123", size=45)]
    for _ in range(ITERATIONS):
        seed = bytearray(rng.choice(seeds))
        for _ in range(rng.randrange(1, 5)):
            seed[rng.randrange(len(seed))] = rng.randrange(256)
        blob = bytes(seed)
        for parse in (windows.parse_disk_extents, windows.parse_storage_descriptor_serial):
            with contextlib.suppress(ReadFailure):
                parse(blob)


def test_reader_functions_off_windows_report_not_on_this_platform() -> None:
    import sys

    if sys.platform == "win32":
        pytest.skip("the stubs exist only off Windows")
    for reader in (
        windows.read_smbios_raw,
        windows.read_boot_disk_serial,
        windows.read_permanent_mac,
        windows.read_machine_guid,
    ):
        with pytest.raises(ReadFailure) as excinfo:
            reader()
        assert excinfo.value.reason is SourceFailure.NOT_ON_THIS_PLATFORM


@pytest.mark.parametrize(
    ("code", "reason", "os_error"),
    [
        (5, SourceFailure.PERMISSION_DENIED, None),
        (2, SourceFailure.MISSING, None),
        (3, SourceFailure.MISSING, None),
        (1117, SourceFailure.IO_ERROR, 1117),
    ],
)
def test_win_error_codes_map_to_exactly_one_reason(
    code: int, reason: SourceFailure, os_error: int | None
) -> None:
    failure = windows._failure_from_win_error(code)
    assert failure.reason is reason
    assert failure.os_error == os_error
