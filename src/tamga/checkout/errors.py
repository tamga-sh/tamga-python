"""Client-side verdicts raised by offline verification of signed files and proofs.

Every class here is a ``ValueError``. Both ``verify()`` methods in this package
have always documented ``ValueError`` as the one catch-all for "this file cannot
be accepted", and a caller written as ``except (ValueError, LicenseFileExpired):``
must keep catching every rejection added by the 2026-11 hardening. Each carries a
stable ``code`` — the same spelling every Tamga SDK uses — so a caller can branch
on it without importing a dozen classes.

**What carries a payload.** The state errors (:class:`LicenseSuspended`,
:class:`LicenseExpired`) are raised only *after* the signature, the payload shape
and the key/``exp``/``iat`` checks have passed, so ``license`` and ``claims`` on
them are authentic. An application with a grace period can catch one and keep
reading the signed limits. Errors raised by steps 1-6 (signature, encryption, decode,
shape, key, product/policy) never expose the
payload.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from tamga.checkout.license_file import LicenseFileClaims
    from tamga.models.license import LicenseResource


class OfflineVerificationError(ValueError):
    """Base class for a verified-but-unacceptable offline file or proof.

    Attributes:
        code: Stable machine-matchable identifier, e.g. ``"PRODUCT_MISMATCH"``.
    """

    code: str = "OFFLINE_VERIFICATION_FAILED"

    def __init__(self, message: str) -> None:
        """Initialize with a human-readable message that never contains payload data."""
        super().__init__(message)


class ProductMismatch(OfflineVerificationError):
    """``product_id`` differs from the one the caller expected."""

    code = "PRODUCT_MISMATCH"


class PolicyMismatch(OfflineVerificationError):
    """``policy_id`` is not one of the policies the caller expected."""

    code = "POLICY_MISMATCH"


class LicenseMismatch(OfflineVerificationError):
    """A machine file belongs to a different license than the ``.lic`` it was paired with."""

    code = "LICENSE_MISMATCH"


class FingerprintMismatch(OfflineVerificationError):
    """A machine file is bound to a different fingerprint than the caller's."""

    code = "FINGERPRINT_MISMATCH"


class LicenseKeyMismatch(OfflineVerificationError):
    """A plain ``.lic`` embeds a different license key than the one the caller holds."""

    code = "LICENSE_KEY_MISMATCH"


class EncryptionRequired(OfflineVerificationError):
    """``require_encrypted`` was set and the file is a plain (base64) one."""

    code = "ENCRYPTION_REQUIRED"


class ExpiryRequired(OfflineVerificationError):
    """``require_expiry`` was set and the file carries no signed ``exp``."""

    code = "EXPIRY_REQUIRED"


class FileNotYetValid(OfflineVerificationError):
    """The file's signed ``iat`` lies in the future — the clock-rollback signal."""

    code = "FILE_NOT_YET_VALID"


class _LicenseStateError(OfflineVerificationError):
    """Shared shape of the two license-state errors: they carry the verified license."""

    def __init__(
        self,
        message: str,
        *,
        license: LicenseResource | None = None,
        claims: LicenseFileClaims | None = None,
    ) -> None:
        """Initialize with the already-authenticated license and claims."""
        super().__init__(message)
        self.license = license
        self.claims = claims


class LicenseSuspended(_LicenseStateError):
    """The signed license says ``suspended``.

    Attributes:
        license: The verified license, when raised from a ``.lic`` file.
        claims: The signed claims, when raised from a ``.lic`` file.
    """

    code = "LICENSE_SUSPENDED"


class LicenseExpired(_LicenseStateError):
    """The signed license's own ``expiry`` has passed (beyond the clock-skew tolerance).

    Distinct from ``tamga.checkout.license_file.LicenseFileExpired``, which is
    the *file's* ``exp``: a file can be fresh while the license inside it is
    over, and the right reaction differs (renew vs. re-checkout).

    Attributes:
        license: The verified license, when raised from a ``.lic`` file.
        claims: The signed claims, when raised from a ``.lic`` file.
    """

    code = "LICENSE_EXPIRED"


class EntitlementsMissing(OfflineVerificationError):
    """One or more required entitlement codes are absent from the signed list.

    Attributes:
        missing: The required codes that were not present, sorted.
    """

    code = "ENTITLEMENTS_MISSING"

    def __init__(self, missing: Iterable[str]) -> None:
        """Initialize with the missing codes."""
        self.missing: tuple[str, ...] = tuple(sorted(missing))
        super().__init__(f"the license lacks required entitlements: {list(self.missing)}")


class EntitlementsUnavailable(OfflineVerificationError):
    """Entitlements were required but the file carries no ``entitlements`` list.

    Fail closed: an older server omits the list, and "absent" must not read as
    "granted".
    """

    code = "ENTITLEMENTS_UNAVAILABLE"


class ProofTooOld(OfflineVerificationError):
    """An offline proof's ``iat`` is older than the caller's ``max_age``."""

    code = "PROOF_TOO_OLD"


class ProofNotYetValid(OfflineVerificationError):
    """An offline proof's ``iat`` lies in the future beyond the skew tolerance."""

    code = "PROOF_NOT_YET_VALID"


class ProofMismatch(OfflineVerificationError):
    """An offline proof's signed account, machine or dataset is not the one the caller expected."""

    code = "PROOF_MISMATCH"
