"""The account namespace and the hash that turns a detected value into a fingerprint."""

from __future__ import annotations

import re
from uuid import UUID

from tamga.fingerprint.components import machine_fingerprint
from tamga.fingerprint.hardware.model import SCHEME, InvalidNamespaceError, Source

_UUID_PATTERN = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
)


def validate_namespace(namespace: str | UUID) -> str:
    """Return ``namespace`` as lowercase hyphenated UUID text, or refuse it.

    A slug is refused rather than accepted: one app using the slug and another
    the UUID would split one machine into two seats.

    Raises:
        InvalidNamespaceError: If it is not a UUID in lowercase hyphenated
            form. The message does not repeat the rejected value.
    """
    if isinstance(namespace, UUID):
        return str(namespace)
    if not isinstance(namespace, str) or _UUID_PATTERN.fullmatch(namespace) is None:
        raise InvalidNamespaceError(
            "namespace must be the Tamga account UUID in lowercase hyphenated form "
            "(8-4-4-4-12 hex); an account slug is not accepted"
        )
    return namespace


def hash_value(namespace: str, source: Source, normalised_value: str) -> str:
    """Return the fingerprint hex for an already-validated namespace and normalised value.

    Reuses the v1 ``machine_fingerprint``: sorted labelled components, the
    unit separator, SHA-256, lowercase hex. No other hashing code exists.
    """
    return machine_fingerprint(
        [
            ("scheme", SCHEME),
            ("ns", namespace),
            ("source", source.value),
            ("value", normalised_value),
        ]
    )
