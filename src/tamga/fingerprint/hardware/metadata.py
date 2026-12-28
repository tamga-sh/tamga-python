"""The activation ``metadata`` the SDK writes next to a fingerprint."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from tamga.fingerprint.hardware.model import (
    HardwareFingerprint,
    InvalidMetadataError,
    ReservedMetadataKeyError,
)
from tamga.installation import InstallationFingerprint

#: ``metadata.fingerprint`` belongs to the SDK; a caller cannot use the key.
RESERVED_METADATA_KEY = "fingerprint"

CUSTOM_SCHEME = "custom"


def activation_metadata(
    fingerprint: str | HardwareFingerprint | InstallationFingerprint,
    caller_metadata: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Return the ``metadata`` to send on activation: the caller's keys plus ``fingerprint``.

    A detected fingerprint records its scheme, source and strength so the
    server can flag one below the policy minimum. A plain string is a custom
    fingerprint and records ``{"scheme": "custom"}``. The caller's mapping is
    not modified; every other key passes through unchanged.

    Raises:
        tamga.fingerprint.InvalidMetadataError: If ``caller_metadata`` is neither ``None``
            nor a mapping. Nothing is coerced or dropped: ``[]`` and ``""`` are errors too.
        tamga.fingerprint.ReservedMetadataKeyError: If ``caller_metadata``
            already holds the ``fingerprint`` key. It is refused rather than
            overwritten or silently dropped.
    """
    if caller_metadata is not None and not isinstance(caller_metadata, Mapping):
        kind = type(caller_metadata).__name__
        raise InvalidMetadataError(
            f"metadata must be a mapping (a JSON object) or None, got {kind}"
        )
    if caller_metadata is not None and RESERVED_METADATA_KEY in caller_metadata:
        raise ReservedMetadataKeyError(
            f"metadata key {RESERVED_METADATA_KEY!r} is reserved for the SDK's fingerprint "
            "description; rename your own key"
        )
    if isinstance(fingerprint, (HardwareFingerprint, InstallationFingerprint)):
        written = fingerprint.metadata()
    else:
        written = {RESERVED_METADATA_KEY: {"scheme": CUSTOM_SCHEME}}
    return {**(caller_metadata or {}), **written}
