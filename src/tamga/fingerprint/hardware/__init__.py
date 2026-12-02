"""Hardware fingerprint detection.

Reads one hardware source of this machine without running any process, and
hashes it together with the Tamga account UUID into a fingerprint that carries
the source label and strength. See the README section "Machine fingerprints".
"""

from __future__ import annotations

from tamga.fingerprint.hardware.detector import Detector, detect
from tamga.fingerprint.hardware.metadata import activation_metadata
from tamga.fingerprint.hardware.model import (
    DetectError,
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
)

__all__ = [
    "DetectError",
    "Detector",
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
    "detect",
]
