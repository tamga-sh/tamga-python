"""Normalisation of raw hardware values (contract 3.4). ASCII-only and byte-based.

Never use ``str.strip``, ``str.lower``, ``isdigit``, ``isspace`` or a regular
expression class on raw text here: they can be Unicode- or locale-aware (a
Turkish locale lowercases ``I`` to a dotless ``ı``), and eight ports must agree
byte for byte. Raw values arrive as ``bytes`` and every function returns the
normalised text, or ``None`` when the value is ``missing``.
"""

from __future__ import annotations

import re

#: The six ASCII whitespace bytes trimmed from both ends, and nothing else.
_ASCII_WHITESPACE = b" \t\r\n\x0b\x0c"
_UUID_TEXT = re.compile(
    rb"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}"
)
_MAC_TEXT = re.compile(rb"[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}")
_PRINTABLE_ASCII = re.compile(rb"[\x20-\x7e]+")
_UUID_BYTES = 16
_MAC_BYTES = 6
#: The little-endian first three UUID fields apply from SMBIOS 2.6 on (tuple comparison).
_LITTLE_ENDIAN_FROM = (2, 6)


def trim(raw: bytes) -> bytes:
    """Trim ASCII whitespace (space, tab, CR, LF, VT, FF) from both ends."""
    return raw.strip(_ASCII_WHITESPACE)


def _printable_text(raw: bytes) -> bytes | None:
    trimmed = trim(raw)
    if _PRINTABLE_ASCII.fullmatch(trimmed) is None:
        return None
    return trimmed


def serial(raw: bytes) -> str | None:
    """Trim, then require non-empty bytes all in ``0x20``-``0x7E``; keep the case."""
    text = _printable_text(raw)
    return None if text is None else text.decode("ascii")


def machine_id(raw: bytes) -> str | None:
    """Like :func:`serial`, then lowercase with an ASCII-only fold; the format is not checked."""
    text = _printable_text(raw)
    return None if text is None else text.lower().decode("ascii")


def uuid_from_text(raw: bytes) -> str | None:
    """Trim, then require exactly ``8-4-4-4-12`` ASCII hex digits; emit lowercase."""
    text = trim(raw)
    if _UUID_TEXT.fullmatch(text) is None:
        return None
    return text.lower().decode("ascii")


def uuid_from_bytes(raw: bytes, version: tuple[int, int]) -> str | None:
    """Format 16 raw SMBIOS UUID bytes, applying the SMBIOS byte-order rule.

    From version 2.6 (compared as a tuple, so 3.0 swaps) the first three fields
    are little-endian: bytes 0-3, 4-5 and 6-7 are reversed. Earlier versions
    use RFC 4122 order. This is the Linux kernel's ``dmi_scan.c`` rule.
    """
    if len(raw) != _UUID_BYTES:
        return None
    ordered = raw
    if version >= _LITTLE_ENDIAN_FROM:
        ordered = raw[3::-1] + raw[5:3:-1] + raw[7:5:-1] + raw[8:]
    digits = ordered.hex()
    return f"{digits[:8]}-{digits[8:12]}-{digits[12:16]}-{digits[16:20]}-{digits[20:]}"


def mac_from_text(raw: bytes) -> str | None:
    """Trim, then require six ``:``-separated pairs of ASCII hex digits; emit lowercase."""
    text = trim(raw)
    if _MAC_TEXT.fullmatch(text) is None:
        return None
    return text.lower().decode("ascii")


def mac_from_bytes(raw: bytes) -> str | None:
    """Format exactly six bytes as ``aa:bb:cc:dd:ee:ff``."""
    if len(raw) != _MAC_BYTES:
        return None
    return ":".join(f"{byte:02x}" for byte in raw)


def is_unusable_mac(mac: str) -> bool:
    """All-zero and broadcast addresses are never a permanent MAC."""
    return mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff")
