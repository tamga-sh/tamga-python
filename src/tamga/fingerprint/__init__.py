"""Machine fingerprints: hardware detection and caller-chosen canonicalisation.

Two ways to get the string ``activate_machine`` registers:

- :func:`detect` reads one hardware source of this machine (SMBIOS, boot-disk
  serial, ...) and returns a :class:`HardwareFingerprint` that records which
  source was used and how strong it is. See :mod:`tamga.fingerprint.hardware`.
- :func:`machine_fingerprint` canonicalises components the caller chose. See
  :mod:`tamga.fingerprint.components`.
"""

from __future__ import annotations

from tamga.fingerprint.components import (
    ASCII_WHITESPACE,
    FINGERPRINT_DOMAIN,
    FINGERPRINT_SEPARATOR,
    FingerprintComponentError,
    FingerprintComponents,
    canonical_form,
    machine_fingerprint,
)
from tamga.fingerprint.hardware import (
    DetectError,
    Detector,
    HardwareFingerprint,
    InvalidMetadataError,
    InvalidNamespaceError,
    InvalidOptionsError,
    NoUsableSourceError,
    ReservedMetadataKeyError,
    Source,
    SourceAttempt,
    SourceFailure,
    Strength,
    activation_metadata,
    detect,
)

__all__ = [
    "ASCII_WHITESPACE",
    "FINGERPRINT_DOMAIN",
    "FINGERPRINT_SEPARATOR",
    "DetectError",
    "Detector",
    "FingerprintComponentError",
    "FingerprintComponents",
    "HardwareFingerprint",
    "InvalidMetadataError",
    "InvalidNamespaceError",
    "InvalidOptionsError",
    "NoUsableSourceError",
    "ReservedMetadataKeyError",
    "Source",
    "SourceAttempt",
    "SourceFailure",
    "Strength",
    "activation_metadata",
    "canonical_form",
    "detect",
    "machine_fingerprint",
]
