"""Result and error types for hardware fingerprint detection.

Nothing in this module can hold a raw hardware value (a serial, an SMBIOS
UUID, a MAC address): ``HardwareFingerprint`` carries the namespaced SHA-256
result and the source *label* only, and the errors carry source labels and
reason codes only. Both are safe to log.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any

#: The scheme string written to ``metadata.fingerprint.scheme`` and hashed as
#: the ``scheme`` component. Any change to the detection contract bumps it.
SCHEME = "tamga-hw-v1"


class Source(str, Enum):
    """Where a fingerprint was read from. Values are stable wire strings."""

    SMBIOS_SYSTEM_UUID = "smbios-system-uuid"
    SMBIOS_SERIAL = "smbios-serial"
    PLATFORM_UUID = "platform-uuid"
    BOOT_DISK_SERIAL = "boot-disk-serial"
    PERMANENT_MAC = "permanent-mac"
    OS_MACHINE_ID = "os-machine-id"

    def __str__(self) -> str:
        """Return the wire label."""
        return self.value

    @property
    def strength(self) -> Strength:
        """How hard this source is to copy with a disk image."""
        return _STRENGTH_BY_SOURCE[self]


class Strength(str, Enum):
    """How much an identifier resists casual cloning. Values are stable wire strings."""

    HARDWARE = "hardware"
    HARDWARE_WEAK = "hardware-weak"
    OS_INSTALL = "os-install"

    def __str__(self) -> str:
        """Return the wire label."""
        return self.value


_STRENGTH_BY_SOURCE: dict[Source, Strength] = {
    Source.SMBIOS_SYSTEM_UUID: Strength.HARDWARE,
    Source.SMBIOS_SERIAL: Strength.HARDWARE,
    Source.PLATFORM_UUID: Strength.HARDWARE,
    Source.BOOT_DISK_SERIAL: Strength.HARDWARE,
    Source.PERMANENT_MAC: Strength.HARDWARE_WEAK,
    Source.OS_MACHINE_ID: Strength.OS_INSTALL,
}


class SourceFailure(str, Enum):
    """Why one source could not be used. Values are stable wire strings."""

    NOT_ON_THIS_PLATFORM = "not-on-this-platform"
    PERMISSION_DENIED = "permission-denied"
    MISSING = "missing"
    PLACEHOLDER = "placeholder"
    IO_ERROR = "io-error"

    def __str__(self) -> str:
        """Return the wire label."""
        return self.value


@dataclass(frozen=True)
class SourceAttempt:
    """One source that was tried and why it was not used.

    Attributes:
        source: The source that was tried.
        reason: The single reason it failed.
        os_error: The OS error number for ``io-error``, else ``None``. Never a
            path or a value read from the system.
    """

    source: Source
    reason: SourceFailure
    os_error: int | None = None

    def __str__(self) -> str:
        """Render as ``<source>: <reason>`` (plus the OS error number, if any)."""
        suffix = f" (os error {self.os_error})" if self.os_error is not None else ""
        return f"{self.source.value}: {self.reason.value}{suffix}"


@dataclass(frozen=True)
class HardwareFingerprint:
    """A detected machine fingerprint and where it came from.

    ``value`` is the 64-character lowercase hex SHA-256 over the scheme, the
    account namespace, the source label and the normalised raw value; the raw
    value itself never leaves the detecting function. ``repr()`` shows the
    source and strength only.

    Attributes:
        value: The fingerprint to register with the server.
        source: Which source produced it. Persist this label and pin it with
            ``sources=[label]`` on later runs.
        strength: How hard the source is to copy.
    """

    value: str
    source: Source
    strength: Strength

    def __repr__(self) -> str:
        """Show source and strength; the value is withheld so a log line stays harmless."""
        return (
            f"HardwareFingerprint(source={self.source.value!r}, strength={self.strength.value!r})"
        )

    def metadata(self) -> dict[str, Any]:
        """The ``metadata`` fragment written on activation (``metadata.fingerprint``)."""
        return {
            "fingerprint": {
                "scheme": SCHEME,
                "source": self.source.value,
                "strength": self.strength.value,
            }
        }


class DetectError(Exception):
    """Base class for hardware fingerprint detection failures."""


class InvalidNamespaceError(DetectError, ValueError):
    """The account namespace is not a lowercase hyphenated UUID.

    A slug is refused on purpose: one app using the slug and another the UUID
    would split one machine into two seats. The message never repeats the
    rejected value.
    """


class InvalidOptionsError(DetectError, ValueError):
    """The ``sources`` pin or the opt-in is invalid; raised before anything is read.

    An empty list, a repeated label, an unknown label, or ``os-machine-id``
    without ``allow_os_install_ids`` (a pin cannot bypass the opt-in). It is
    never a per-source reason. A valid label that does not exist on this
    platform is not an options error.
    """


class NoUsableSourceError(DetectError):
    """No source produced a usable value.

    Attributes:
        attempts: Every source that was tried, in order, with its reason. Empty
            when the platform has no hardware source at all
            (``not-on-this-platform``).
    """

    def __init__(self, attempts: tuple[SourceAttempt, ...]) -> None:
        """Build the message from labels and reason codes only."""
        self.attempts = attempts
        if attempts:
            detail = "; ".join(str(attempt) for attempt in attempts)
        else:
            detail = SourceFailure.NOT_ON_THIS_PLATFORM.value
        super().__init__(f"no usable hardware fingerprint source: {detail}")


class ReservedMetadataKeyError(ValueError):
    """The caller's own ``metadata`` already holds the reserved ``fingerprint`` key.

    A ``ValueError``, like ``FingerprintComponentError``, and deliberately not a
    ``TamgaError``: it is a local usage error raised before any request, not an API
    response, so it has no HTTP status or server code.
    """


class InvalidMetadataError(ValueError):
    """The caller's ``metadata`` is not a mapping (or ``None``); raised before any request."""


class ReadFailure(Exception):
    """Internal: a platform reader could not produce a value for one source.

    Carries the reason code and, for ``io-error``, the OS error number. It
    never carries a path or a value read from the system.
    """

    def __init__(self, reason: SourceFailure, os_error: int | None = None) -> None:
        """Record the reason; the message is the reason code alone."""
        super().__init__(reason.value)
        self.reason = reason
        self.os_error = os_error


def failure_from_oserror(exc: OSError) -> ReadFailure:
    """Map an ``OSError`` to exactly one reason: missing, permission-denied or io-error."""
    if isinstance(exc, PermissionError):
        return ReadFailure(SourceFailure.PERMISSION_DENIED)
    if isinstance(exc, FileNotFoundError):
        return ReadFailure(SourceFailure.MISSING)
    return ReadFailure(SourceFailure.IO_ERROR, exc.errno)
