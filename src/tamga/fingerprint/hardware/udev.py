"""Disk serial from a udev database record (contract 3.3, Linux 1)."""

from __future__ import annotations

from tamga.fingerprint.hardware import normalise
from tamga.fingerprint.hardware.fallback import resolve
from tamga.fingerprint.hardware.model import ReadFailure, SourceFailure
from tamga.fingerprint.hardware.placeholder import gate

SERIAL_KEYS: tuple[bytes, ...] = (b"ID_SERIAL_SHORT", b"ID_SCSI_SERIAL")
_PREFIX = b"E:"


def property_values(data: bytes) -> dict[bytes, bytes]:
    """Return the ``E:`` properties of a record; the first line wins for a repeated key.

    Lines end at LF only (a lone CR, VT, FF, NEL, U+2028 does not end one), a
    line counts only if it starts with exactly ``E:``, keys match exactly, and
    the value is everything after the first ``=``. The file is never decoded as
    a whole.
    """
    found: dict[bytes, bytes] = {}
    for line in data.split(b"\n"):
        if not line.startswith(_PREFIX):
            continue
        key, separator, value = line[len(_PREFIX) :].partition(b"=")
        if separator and key not in found:
            found[key] = value
    return found


def candidates(data: bytes) -> list[str | ReadFailure]:
    """The existing serial candidates of a record, in priority order, each judged."""
    properties = property_values(data)
    judged = (gate(normalise.serial(properties[key])) for key in SERIAL_KEYS if key in properties)
    return [ReadFailure(item) if isinstance(item, SourceFailure) else item for item in judged]


def parse_disk_serial(data: bytes) -> str | SourceFailure:
    """The disk serial of a udev record: ``ID_SERIAL_SHORT``, then ``ID_SCSI_SERIAL``."""
    try:
        return resolve(candidates(data))
    except ReadFailure as failure:
        return failure.reason
