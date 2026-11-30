"""Caller-chosen acceptance rules for verified ``.lic`` and machine files.

A valid signature only proves a file was issued by *an* account's key. One
account can run several products on one key set, so a file that verifies is not
thereby *your product's* file, nor still in force. These options are how an
application states what it will accept; they are all optional and checked after
the signature, in the order documented on
:meth:`tamga.checkout.license_file.LicenseFile.verify_with_key_set`.

Pass the product with ``expected_product_id`` — the single most important line
of an integration — and set ``require_encrypted``/``require_expiry`` unless you
have a reason not to.
"""

from __future__ import annotations

from collections.abc import Collection
from dataclasses import dataclass
from uuid import UUID


def _as_uuid(value: UUID | str) -> UUID:
    return value if isinstance(value, UUID) else UUID(str(value))


def normalize_uuids(values: Collection[UUID | str] | None) -> frozenset[UUID] | None:
    """Parse a collection of ids once, so comparisons never depend on string casing."""
    if values is None:
        return None
    try:
        return frozenset(_as_uuid(v) for v in values)
    except ValueError as exc:
        raise ValueError("expected_policy_ids contains a value that is not a UUID") from exc


@dataclass(frozen=True)
class LicenseVerifyOptions:
    """Rules applied to a verified ``.lic`` file.

    Attributes:
        expected_product_id: The product this application is. A licence of any
            other product raises :class:`~tamga.checkout.errors.ProductMismatch`.
            Strongly recommended: one account has **one** signing key set, so
            without this a licence for your customer's other product verifies.
        expected_policy_ids: Acceptable policies. A licence under any other
            raises :class:`~tamga.checkout.errors.PolicyMismatch`.
        require_encrypted: Reject a plain (``base64+...``) file with
            :class:`~tamga.checkout.errors.EncryptionRequired`. Plain files
            embed the licence key in readable base64 and, unlike encrypted ones,
            need no secret to read or edit-and-resign-free copy. Set it to
            ``True``; the default is ``False`` only for compatibility.
        require_expiry: Reject a file without a signed ``exp`` with
            :class:`~tamga.checkout.errors.ExpiryRequired`. A file with no
            ``exp`` is valid forever once copied.
        enforce_license_state: ``True`` (the default) rejects a suspended
            licence (:class:`~tamga.checkout.errors.LicenseSuspended`) and one
            whose ``expiry`` passed more than the 60 s skew ago
            (:class:`~tamga.checkout.errors.LicenseExpired`). Both carry the
            verified licence, so an application with a grace period can catch
            them and keep reading the signed limits.
        required_entitlements: Entitlement codes that must all be in the signed
            ``entitlements`` list. A missing code raises
            :class:`~tamga.checkout.errors.EntitlementsMissing`; a file with no
            list at all raises
            :class:`~tamga.checkout.errors.EntitlementsUnavailable`.
    """

    expected_product_id: UUID | str | None = None
    expected_policy_ids: Collection[UUID | str] | None = None
    require_encrypted: bool = False
    require_expiry: bool = False
    enforce_license_state: bool = True
    required_entitlements: Collection[str] | None = None


@dataclass(frozen=True)
class MachineVerifyOptions:
    """Rules applied to a verified machine file.

    A machine file carries no ``product_id``; bind its product through its
    ``.lic`` (see ``tamga.checkout.pair.verify_license_and_machine``).

    Attributes:
        require_encrypted: Reject a plain machine file.
        require_expiry: Reject a file without a signed ``exp``.
        expected_license_id: The licence this machine must belong to.
        expected_policy_ids: Acceptable policies.
    """

    require_encrypted: bool = False
    require_expiry: bool = False
    expected_license_id: UUID | str | None = None
    expected_policy_ids: Collection[UUID | str] | None = None
