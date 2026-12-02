"""Placeholder rejection (contract 3.5), applied to an already-normalised value."""

from __future__ import annotations

from tamga.fingerprint.hardware.model import SourceFailure

PLACEHOLDER_UUIDS: frozenset[str] = frozenset(
    {
        "00000000-0000-0000-0000-000000000000",
        "ffffffff-ffff-ffff-ffff-ffffffffffff",
        "03000200-0400-0500-0006-000700080009",
        "00020003-0004-0005-0006-000700080009",
    }
)

#: Compared ASCII case-insensitively against the whole value: no substring and no
#: punctuation tolerance, so ``Default string.`` and ``to be filled by o.e.m`` pass.
PLACEHOLDER_STRINGS: frozenset[str] = frozenset(
    {
        "none",
        "not specified",
        "not settable",
        "not applicable",
        "n/a",
        "default string",
        "to be filled by o.e.m.",
        "system serial number",
        "chassis serial number",
        "base board serial number",
        "0",
        "123456789",
        "0123456789",
    }
)


def _ascii_lower(value: str) -> str:
    # `str.lower` would fold non-ASCII letters too; only A-Z may fold.
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in value)


def is_placeholder(value: str) -> bool:
    """Whether a normalised, non-empty value is a known filler.

    True for the four listed UUIDs, the listed strings (ASCII case-insensitively,
    whole value) and any value made of one repeated character (case-sensitive; a
    single character counts, and a hyphenated UUID of one digit is not caught).
    """
    if value in PLACEHOLDER_UUIDS or _ascii_lower(value) in PLACEHOLDER_STRINGS:
        return True
    return len(value) > 0 and value.count(value[0]) == len(value)


def gate(normalised: str | None) -> str | SourceFailure:
    """The pipeline's last step: ``missing`` for no value, ``placeholder`` for a filler."""
    if normalised is None:
        return SourceFailure.MISSING
    if is_placeholder(normalised):
        return SourceFailure.PLACEHOLDER
    return normalised
