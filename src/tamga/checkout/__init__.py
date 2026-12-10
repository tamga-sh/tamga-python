"""Offline verification: ``.lic`` license files and machine files.

Both formats share the same outer ``{enc, sig, alg}`` envelope, are signed with
ML-DSA-87, and differ in encryption key derivation — see
``tamga.checkout.license_file`` and ``tamga.checkout.machine_file``.

Both also carry a signed ``kid`` claim naming the key that signed them, which is
what makes an account's signing-key rotation survivable offline: verify against a
``tamga.checkout.key_set.SigningKeySet`` instead of a single public key, and a
file signed before the rotation still verifies, while one naming a key you do not
hold is reported as such instead of as a forgery.
"""

from __future__ import annotations

from tamga.checkout.errors import (
    EncryptionRequired,
    EntitlementsMissing,
    EntitlementsUnavailable,
    ExpiryRequired,
    FileNotYetValid,
    FingerprintMismatch,
    LicenseExpired,
    LicenseKeyMismatch,
    LicenseMismatch,
    LicenseSuspended,
    OfflineVerificationError,
    PolicyMismatch,
    ProductMismatch,
    ProofNotYetValid,
    ProofTooOld,
)
from tamga.checkout.key_set import (
    NoUsableSigningKeyError,
    SigningKeyError,
    SigningKeySet,
    UnknownSigningKeyError,
)
from tamga.checkout.license_file import LicenseFile, LicenseFileExpired, VerifiedLicenseFile
from tamga.checkout.machine_file import MachineFile, MachineFileExpired, VerifiedMachineFile
from tamga.checkout.options import LicenseVerifyOptions, MachineVerifyOptions
from tamga.checkout.pair import VerifiedLicenseAndMachine, verify_license_and_machine
from tamga.crypto.ml_dsa import key_id
from tamga.models.signing_key import SigningKey

__all__ = [
    "EncryptionRequired",
    "EntitlementsMissing",
    "EntitlementsUnavailable",
    "ExpiryRequired",
    "FileNotYetValid",
    "FingerprintMismatch",
    "LicenseExpired",
    "LicenseFileExpired",
    "LicenseKeyMismatch",
    "LicenseMismatch",
    "LicenseSuspended",
    "LicenseVerifyOptions",
    "MachineFileExpired",
    "MachineVerifyOptions",
    "OfflineVerificationError",
    "PolicyMismatch",
    "ProductMismatch",
    "ProofNotYetValid",
    "ProofTooOld",
    "VerifiedLicenseAndMachine",
    "verify_license_and_machine",
    "LicenseFile",
    "MachineFile",
    "NoUsableSigningKeyError",
    "SigningKey",
    "SigningKeyError",
    "SigningKeySet",
    "UnknownSigningKeyError",
    "VerifiedLicenseFile",
    "VerifiedMachineFile",
    "key_id",
]
