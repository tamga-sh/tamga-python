"""The recommended single entry point for offline verification: a ``.lic`` plus its ``.mach``.

Verifying the two files separately leaves gaps no single check closes: a machine
file from *another* licence, or a licence file whose machine file came from a
different policy, each verify on their own. :func:`verify_license_and_machine`
verifies both against one trusted key set and then requires them to belong
together.

**Trust the key set only if it is compiled into your build.** A key set
fetched from ``/signing-keys`` at runtime is only trustworthy in a backend the
vendor controls; an application running on a customer's machine must pin the
public keys in its build. See ``tamga.checkout.key_set``.
"""

from __future__ import annotations

from dataclasses import dataclass, replace

from tamga.checkout.key_set import SigningKeySet
from tamga.checkout.license_file import (
    LicenseFile,
    VerifiedLicenseFile,
    _uuid_of,
)
from tamga.checkout.machine_file import MachineFile, VerifiedMachineFile
from tamga.checkout.options import LicenseVerifyOptions, MachineVerifyOptions
from tamga.models.policy import LicenseScheme


@dataclass(frozen=True)
class VerifiedLicenseAndMachine:
    """Both files, verified and shown to belong together.

    Attributes:
        license: The verified ``.lic``.
        machine: The verified machine file.
    """

    license: VerifiedLicenseFile
    machine: VerifiedMachineFile


def verify_license_and_machine(
    license_pem: str,
    machine_pem: str,
    license_key: str,
    fingerprint: str,
    key_set: SigningKeySet,
    options: LicenseVerifyOptions | None = None,
    *,
    now: int | None = None,
) -> VerifiedLicenseAndMachine:
    """Verify a ``.lic`` and a machine file together.

    On top of each file's own checks (including the fingerprint compare, which is
    always on) this requires:

    - the machine file's ``license_id`` equals the licence's ``id``
      (:class:`~tamga.checkout.errors.LicenseMismatch`);
    - its ``policy_id`` equals the licence's ``policy_id``
      (:class:`~tamga.checkout.errors.PolicyMismatch`);
    - the fingerprint equals the caller's
      (:class:`~tamga.checkout.errors.FingerprintMismatch`);
    - both files are encrypted when ``options.require_encrypted`` is set, and
      both carry an ``exp`` when ``options.require_expiry`` is set.

    The licence's own ``scheme`` — read from the *verified* licence, never from
    either file's unsigned ``alg`` — must be ``ML_DSA_87_SIGN`` or null (which
    means the same). A licence that reports any other scheme was issued by a
    server older than API 0.6.0 and raises
    :class:`~tamga.errors.SchemeNotSupportedError`.

    Args:
        license_pem: The full ``.lic`` text.
        machine_pem: The full machine-file text.
        license_key: The licence key. Decrypts an encrypted file and is compared
            with the key embedded in a plain one.
        fingerprint: This machine's fingerprint.
        key_set: Keys compiled into **your build** — never merged with keys
            fetched at runtime (see the module docstring).
        options: Licence rules; the encryption/expiry ones also apply to the
            machine file.
        now: Trusted Unix time. Pass one that is not the local system clock if
            you defend against clock rollback.

    Returns:
        Both verified results.

    Raises:
        tamga.checkout.errors.OfflineVerificationError: Any mismatch above, or
            any rule in ``options``.
        tamga.errors.SchemeNotSupportedError: The licence's ``scheme`` is not
            ``ML_DSA_87_SIGN``.
        cryptography.exceptions.InvalidSignature: A forged or corrupt file.
        ValueError: Anything else malformed. Every error here is a ``ValueError``
            except ``InvalidSignature``/``InvalidTag``.
    """
    opts = options if options is not None else LicenseVerifyOptions()
    verified_license = LicenseFile.parse(license_pem).verify_with_key_set(
        key_set, license_key, now, options=opts
    )
    resource = verified_license.license

    raw_scheme = resource.attributes.get("scheme")
    try:
        scheme = None if raw_scheme is None else LicenseScheme(raw_scheme)
    except ValueError as exc:
        raise ValueError(
            "malformed license file: the signed license's 'scheme' is not a string"
        ) from exc

    machine_options = replace(
        MachineVerifyOptions(),
        require_encrypted=opts.require_encrypted,
        require_expiry=opts.require_expiry,
        expected_license_id=_uuid_of(resource.id, "license id"),
        expected_policy_ids=[_uuid_of(resource.attributes.get("policy_id"), "policy_id")],
    )
    verified_machine = MachineFile.parse(machine_pem).verify_with_key_set(
        key_set, scheme, license_key, fingerprint, now, options=machine_options
    )
    return VerifiedLicenseAndMachine(license=verified_license, machine=verified_machine)
