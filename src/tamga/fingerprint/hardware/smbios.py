"""SMBIOS structure-table walker (contract 3.3, Windows 1). Pure and bounds-checked.

The walk never trusts a length from firmware: every offset is compared with the
table size before it is read, and a structure that does not fit stops the walk
instead of raising. The first type-1 and the first type-2 structure are used,
with no fall-through to later ones.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from tamga.fingerprint.hardware import normalise
from tamga.fingerprint.hardware.model import SourceFailure
from tamga.fingerprint.hardware.placeholder import gate

Reading = str | SourceFailure

_HEADER_BYTES = 4
_TYPE_SYSTEM = 1
_TYPE_BASEBOARD = 2
_TYPE_END = 127
_SERIAL_INDEX_OFFSET = 0x07
_SERIAL_MIN_LENGTH = 0x08
_UUID_OFFSET = 0x08
_UUID_MIN_LENGTH = 0x18
_RAW_HEADER_BYTES = 8


@dataclass(frozen=True)
class SmbiosFields:
    """The three values the SMBIOS table can give, each a normalised value or a reason."""

    system_uuid: Reading
    system_serial: Reading
    board_serial: Reading


_ALL_MISSING = SmbiosFields(SourceFailure.MISSING, SourceFailure.MISSING, SourceFailure.MISSING)


def _string_set(table: bytes, start: int) -> tuple[list[bytes], int] | None:
    """Return ``(strings, offset after the set)``, or ``None`` if its double NUL is not inside."""
    end = table.find(b"\x00\x00", start)
    if end == -1:
        return None
    content = table[start:end]
    strings = content.split(b"\x00") if content else []
    return strings, end + 2


def _serial(table: bytes, offset: int, length: int, strings: list[bytes]) -> Reading:
    if length < _SERIAL_MIN_LENGTH:
        return SourceFailure.MISSING
    index = table[offset + _SERIAL_INDEX_OFFSET]
    if index == 0 or index > len(strings):
        return SourceFailure.MISSING
    return gate(normalise.serial(strings[index - 1]))


def parse_table(version: tuple[int, int], table: bytes) -> SmbiosFields:
    """Walk an SMBIOS structure table (the bytes after the ``RawSMBIOSData`` header)."""
    system_uuid: Reading = SourceFailure.MISSING
    system_serial: Reading = SourceFailure.MISSING
    board_serial: Reading = SourceFailure.MISSING
    seen_system = False
    seen_baseboard = False
    offset = 0
    while offset + _HEADER_BYTES <= len(table):
        structure_type = table[offset]
        length = table[offset + 1]
        if structure_type == _TYPE_END or length < _HEADER_BYTES:
            break
        formatted_end = offset + length
        if formatted_end > len(table):
            break
        parsed = _string_set(table, formatted_end)
        if parsed is None:
            break
        strings, next_offset = parsed
        if structure_type == _TYPE_SYSTEM and not seen_system:
            seen_system = True
            system_serial = _serial(table, offset, length, strings)
            if length >= _UUID_MIN_LENGTH:
                raw = table[offset + _UUID_OFFSET : offset + _UUID_OFFSET + 16]
                system_uuid = gate(normalise.uuid_from_bytes(raw, version))
        elif structure_type == _TYPE_BASEBOARD and not seen_baseboard:
            seen_baseboard = True
            board_serial = _serial(table, offset, length, strings)
        offset = next_offset
    return SmbiosFields(system_uuid, system_serial, board_serial)


def parse_raw(buffer: bytes) -> SmbiosFields:
    """Parse a whole ``RawSMBIOSData`` buffer as ``GetSystemFirmwareTable('RSMB')`` returns it.

    Byte 1 is the major and byte 2 the minor version; bytes 0 and 3 are ignored;
    ``Length`` (u32 little-endian at 4) bounds the table and is clamped to the
    bytes present. A buffer under 8 bytes is ``missing`` for every field.
    """
    if len(buffer) < _RAW_HEADER_BYTES:
        return _ALL_MISSING
    (length,) = struct.unpack_from("<I", buffer, 4)
    present = len(buffer) - _RAW_HEADER_BYTES
    table = buffer[_RAW_HEADER_BYTES : _RAW_HEADER_BYTES + min(length, present)]
    return parse_table((buffer[1], buffer[2]), table)
