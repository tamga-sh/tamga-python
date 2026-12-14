"""Errors of the offline-activation module.

Every class is an :class:`~tamga.checkout.errors.OfflineVerificationError` (and so a
``ValueError``), so ``except OfflineVerificationError`` or the documented
``except ValueError`` catch every refusal of an import, a start-up verification or a
request. Each carries a stable ``code``: the cross-SDK name (never on the wire) that a
caller can branch on without importing a dozen classes. The checklist errors of the pair
verifier (``FingerprintMismatch``, ``ProductMismatch``, ``FileNotYetValid``,
``LicenseExpired`` ...) are raised as themselves, not wrapped.

Messages never contain the licence key, the fingerprint, a bundle or a state record.
"""

from __future__ import annotations

from tamga.checkout.errors import OfflineVerificationError


class OfflineError(OfflineVerificationError):
    """Base class of every offline-activation failure."""

    code = "OFFLINE_ERROR"


class OfflineBundleInvalid(OfflineError):
    """The bundle is not a genuine bundle for this build.

    Format, ``alg``, base64, size, signature, unknown signing key and payload shape all
    land here with one fixed message, so a forgery cannot learn which check it failed.
    """

    code = "OFFLINE_BUNDLE_INVALID"

    def __init__(self) -> None:
        """Initialize with the one fixed message."""
        super().__init__("offline bundle is invalid (OFFLINE_BUNDLE_INVALID)")


class OfflineNoPendingRequest(OfflineError):
    """No request is waiting for an answer.

    Nothing was requested, the answer was already imported, the request was discarded or
    it is older than 30 days.
    """

    code = "OFFLINE_NO_PENDING_REQUEST"

    def __init__(self) -> None:
        """Initialize with the fixed message."""
        super().__init__("no offline request is pending (OFFLINE_NO_PENDING_REQUEST)")


class OfflineNonceMismatch(OfflineError):
    """The bundle answers another request than the pending one."""

    code = "OFFLINE_NONCE_MISMATCH"

    def __init__(self) -> None:
        """Initialize with the fixed message."""
        super().__init__("bundle does not answer the pending request (OFFLINE_NONCE_MISMATCH)")


class OfflineBundleOutdated(OfflineError):
    """A renewal that is not newer than the installed bundle, or is for another seat."""

    code = "OFFLINE_BUNDLE_OUTDATED"

    def __init__(self) -> None:
        """Initialize with the fixed message."""
        super().__init__("bundle is not newer than the installed one (OFFLINE_BUNDLE_OUTDATED)")


class OfflineBundleRevoked(OfflineError):
    """The bundle was handed back through a deactivation receipt on this device."""

    code = "OFFLINE_BUNDLE_REVOKED"

    def __init__(self) -> None:
        """Initialize with the fixed message."""
        super().__init__("bundle was deactivated on this device (OFFLINE_BUNDLE_REVOKED)")


class OfflineAlreadyInstalled(OfflineError):
    """A bundle is already installed, so another activation would strand its seat."""

    code = "OFFLINE_ALREADY_INSTALLED"

    def __init__(self) -> None:
        """Initialize with the fixed message."""
        super().__init__(
            "a bundle is already installed; renew it or deactivate it first "
            "(OFFLINE_ALREADY_INSTALLED)"
        )


class OfflineReceiptLimit(OfflineError):
    """Too many deactivation receipts are waiting to be carried to the page.

    The installed bundle was left alone. Clear one receipt first.
    """

    code = "OFFLINE_RECEIPT_LIMIT"

    def __init__(self) -> None:
        """Initialize with the fixed message."""
        super().__init__("too many outstanding deactivation receipts (OFFLINE_RECEIPT_LIMIT)")


class ClockRollback(OfflineError):
    """The system clock is behind the highest time this device has seen.

    The application decides what to do; nothing is verified meanwhile. Importing a fresh
    bundle (a renewal) is the documented way out after a forward clock jump.

    Attributes:
        system_now: The system clock reading, Unix seconds.
        high_water: The highest time this device has seen, Unix seconds.
    """

    code = "CLOCK_ROLLBACK"

    def __init__(self, system_now: int, high_water: int) -> None:
        """Initialize with both readings."""
        self.system_now = system_now
        self.high_water = high_water
        super().__init__(
            f"system clock ({system_now}) is behind the trusted high-water mark "
            f"({high_water}) (CLOCK_ROLLBACK)"
        )


class StateTampered(OfflineError):
    """The sealed state record failed authentication, is malformed or is not a regular file.

    Recover with a new activation request: the server adopts the same machine, so no seat
    is lost. The high-water mark, the revoked-bundle list and the outstanding deactivation
    receipts are lost with it, exactly as if the file had been deleted.
    """

    code = "STATE_TAMPERED"

    def __init__(self, detail: str | None = None) -> None:
        """Initialize, optionally naming what was wrong with the stored bytes."""
        suffix = f": {detail}" if detail else ""
        super().__init__(
            f"offline state record is corrupt or was modified{suffix} (STATE_TAMPERED)"
        )


class StateMissing(OfflineError):
    """Nothing is installed on this device (no record, or a record with no bundle)."""

    code = "STATE_MISSING"

    def __init__(self, detail: str | None = None) -> None:
        """Initialize, optionally saying what was missing."""
        suffix = f": {detail}" if detail else ""
        super().__init__(f"no offline activation is installed{suffix} (STATE_MISSING)")


class StateBackendError(OfflineError):
    """The state backend failed to read, write or lock (an I/O error, not tampering).

    Like every offline error it is a ``ValueError``: a bare ``except ValueError`` around an
    activation also catches a full disk, so branch on ``code`` when the difference matters.
    """

    code = "STATE_BACKEND_ERROR"


class OfflineConfigError(OfflineError):
    """The activator's configuration is unusable.

    A ``ValueError`` like the rest of the module, which is what a caller who validates its
    own settings already expects.
    """

    code = "OFFLINE_CONFIG_INVALID"


class InvalidOfflineRequest(OfflineError):
    """A request this SDK refused to build: the server would not accept it.

    The message names the problem, never a value. The code is the SDK-local
    ``OFFLINE_CONFIG_INVALID``, never the server's wire code ``OFFLINE_REQUEST_INVALID``: a
    refused request never reached the server (A47).
    """

    code = "OFFLINE_CONFIG_INVALID"


class OfflineRequestTooLarge(InvalidOfflineRequest):
    """The built request is longer than the 1536 bytes the server and the QR budget allow.

    An SDK-only name (``OFFLINE_REQUEST_TOO_LARGE``), never sent by the server. It is an
    :class:`InvalidOfflineRequest`, so a handler for every refused request still catches it.
    """

    code = "OFFLINE_REQUEST_TOO_LARGE"
