r"""Machine offline proof v3 — air-gapped verification.

A lighter-weight alternative to full machine checkout for periodic "prove
this machine is still valid" pings in air-gapped environments.
``POST /machines/{id}/actions/generate-offline-proof`` returns
``meta.proof`` as::

    v3.<b64url payload JSON>.<b64url 4627-byte ML-DSA-87 signature>

It is always signed with the account's ML-DSA-87 key (pure, under the context
string ``tamga/offline-proof/v3``, so a licence-file, machine-file or
validation-response signature never verifies as a proof). The signature
covers the **ASCII bytes of the middle segment** (the base64url text, not the
decoded JSON), so a verifier checks it before decoding or parsing anything.
The proof binds the machine to a time (``iat``), to the licence and its product,
and to a verifier-chosen ``dataset`` nonce, and the licence's ``suspended`` flag
rides inside it. Verify it with :func:`verify_offline_proof_v3` or
:meth:`ProofResult.verify`.

The earlier ``v1x0`` (RSA) and ``v2.`` (Ed25519) proofs are gone: a server of API
0.6.0 or later issues neither (``meta.proof_v2`` no longer exists), and neither
verifies against the ML-DSA-87 key set. A ``v2.`` string is refused as malformed.
"""

from __future__ import annotations

import base64
import binascii
import hmac
import json
import re
from dataclasses import dataclass
from typing import Any, Literal
from uuid import UUID

from tamga.checkout.errors import (
    FingerprintMismatch,
    LicenseMismatch,
    LicenseSuspended,
    ProductMismatch,
    ProofMismatch,
    ProofNotYetValid,
    ProofTooOld,
)
from tamga.checkout.key_set import SigningKeySet, _resolve_signing_key
from tamga.checkout.license_file import CLOCK_SKEW_TOLERANCE_SECONDS, _reference_time
from tamga.crypto.ml_dsa import OFFLINE_PROOF_CONTEXT, SIGNATURE_LENGTH
from tamga.crypto.ml_dsa import verify as ml_dsa_verify
from tamga.models.signing_key import SigningKey

PROOF_VERSION_PREFIX: str = "v3."
"""Prefix on every ``meta.proof`` value."""

MAX_AGE_UNLIMITED: Literal["unlimited"] = "unlimited"
"""Pass as ``max_age`` to accept a proof of any age. Deliberately a word, never ``None``/``0``."""

_B64URL_SEGMENT = re.compile(r"[A-Za-z0-9_-]+")

MaxAge = int | Literal["unlimited"]


@dataclass(frozen=True)
class VerifiedProofV3:
    """An offline proof v3 whose signature and claims verified.

    Attributes:
        payload: The whole signed payload as decoded JSON.
        iat: When the server issued the proof, Unix seconds.
        kid: The signed ``kid`` claim.
        license: The signed ``license`` section (``id``, ``policy_id``,
            ``product_id``, ``status``, ``expiry``, ``suspended``).
        dataset: The signed ``dataset`` — the verifier nonce that went in.
        key: The key the signature verified under.
    """

    payload: dict[str, Any]
    iat: int
    kid: str
    license: dict[str, Any]
    dataset: Any
    key: SigningKey


def _b64url_decode(segment: str, what: str) -> bytes:
    if not _B64URL_SEGMENT.fullmatch(segment):
        raise ValueError(f"malformed proof: {what} is not unpadded base64url")
    try:
        return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"malformed proof: {what} is not valid base64url") from exc


def _split_proof_v3(proof: str) -> tuple[str, bytes]:
    """Check the ``v3.<payload>.<signature>`` shape; return the middle segment and the signature."""
    if not proof.startswith(PROOF_VERSION_PREFIX):
        raise ValueError(
            f"malformed proof: expected the {PROOF_VERSION_PREFIX!r} prefix "
            "(v1x0 and v2 proofs were retired with API 0.6.0)"
        )
    parts = proof[len(PROOF_VERSION_PREFIX) :].split(".")
    if len(parts) != 2 or not all(parts):
        raise ValueError("malformed proof: expected exactly 'v3.<payload>.<signature>'")
    payload_segment, signature_segment = parts
    if not _B64URL_SEGMENT.fullmatch(payload_segment):
        raise ValueError("malformed proof: payload is not unpadded base64url")
    signature = _b64url_decode(signature_segment, "signature")
    if len(signature) != SIGNATURE_LENGTH:
        raise ValueError(
            f"malformed proof: the signature is {len(signature)} bytes, expected {SIGNATURE_LENGTH}"
        )
    return payload_segment, signature


def _object(value: object, what: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"malformed proof: {what} is not a JSON object")
    return value


def _same_uuid(actual: object, expected: UUID | str, what: str) -> bool:
    try:
        return UUID(str(actual)) == UUID(str(expected))
    except ValueError as exc:
        raise ValueError(f"malformed proof: {what} is not a UUID") from exc


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def verify_offline_proof_v3(
    proof: str,
    key_set: SigningKeySet,
    *,
    account_id: UUID | str,
    machine_id: UUID | str,
    fingerprint: str,
    max_age: MaxAge,
    license_id: UUID | str | None = None,
    product_id: UUID | str | None = None,
    dataset: Any = None,
    now: int | None = None,
) -> VerifiedProofV3:
    """Verify an offline proof v3 (``meta.proof``).

    Steps, in order: format (including a signature of exactly 4627 bytes); the
    ML-DSA-87 signature (context ``tamga/offline-proof/v3``) over the **ASCII
    bytes of the middle segment, before it is decoded**; decode and parse;
    ``v == 3``; the
    signed account, machine and fingerprint equal the expected ones; optionally
    the signed licence and product do; a suspended licence; ``iat`` not in the
    future; ``iat`` not older than ``max_age``; optionally the signed ``dataset``
    deep-equals the one you sent.

    Send a fresh random ``dataset`` nonce with every generation request and pass
    it back here, so a captured proof cannot be replayed to answer a new
    challenge. ``max_age`` is required because a proof with no age limit is
    valid for as long as anyone holds it.

    Args:
        proof: The ``meta.proof`` string.
        key_set: Keys compiled into **your build**. See ``tamga.checkout.key_set``:
            a key set fetched at runtime is only trustworthy in a backend you
            control.
        account_id: The account the proof must be for.
        machine_id: The machine the proof must be for.
        fingerprint: The machine fingerprint the proof must be for.
        max_age: Largest acceptable ``now - iat`` in seconds, or
            :data:`MAX_AGE_UNLIMITED`.
        license_id: If given, the licence the proof must be for.
        product_id: If given, the product the proof must be for.
        dataset: If given, the value the signed ``dataset`` must deep-equal.
        now: Trusted Unix time; defaults to the system clock.

    Returns:
        The verified proof.

    Raises:
        ValueError: On a malformed proof or payload, or a nonsense ``max_age``.
        cryptography.exceptions.InvalidSignature: The signature does not verify.
        tamga.checkout.key_set.NoUsableSigningKeyError: The set holds no usable key.
        tamga.checkout.errors.ProofMismatch: Account, machine or dataset differs.
        tamga.checkout.errors.FingerprintMismatch: Fingerprint differs.
        tamga.checkout.errors.LicenseMismatch: Licence differs.
        tamga.checkout.errors.ProductMismatch: Product differs.
        tamga.checkout.errors.LicenseSuspended: The signed licence is suspended.
        tamga.checkout.errors.ProofNotYetValid: ``iat`` is more than 60 s ahead.
        tamga.checkout.errors.ProofTooOld: ``now - iat`` exceeds ``max_age``.
    """
    if max_age != MAX_AGE_UNLIMITED and (
        isinstance(max_age, bool) or not isinstance(max_age, int) or max_age < 0
    ):
        raise ValueError(
            "max_age must be a non-negative integer number of seconds or "
            f"{MAX_AGE_UNLIMITED!r}, never None/True/a float"
        )
    reference = _reference_time(now)

    payload_segment, signature = _split_proof_v3(proof)

    # Signature first, over the segment's ASCII bytes: nothing is decoded or parsed
    # until it is authenticated. The payload's own `kid` is read only after every
    # key failed, to tell a stale key set from a forgery (see key_set.py).
    message = payload_segment.encode("ascii")

    def verify(public_key: bytes) -> bool:
        return ml_dsa_verify(public_key, message, signature, context=OFFLINE_PROOF_CONTEXT)

    key, _ = _resolve_signing_key(key_set, verify, lambda: _unverified_proof_kid(payload_segment))

    payload = _object(_parse_json(_b64url_decode(payload_segment, "payload")), "payload")
    if payload.get("v") != 3 or isinstance(payload.get("v"), bool):
        raise ValueError("malformed proof: unsupported payload version (expected v == 3)")

    iat = payload.get("iat")
    if isinstance(iat, bool) or not isinstance(iat, int):
        raise ValueError("malformed proof: 'iat' is missing or not an integer")
    kid = payload.get("kid")
    account = _object(payload.get("account"), "'account'")
    license_section = _object(payload.get("license"), "'license'")
    machine = _object(payload.get("machine"), "'machine'")
    if "dataset" not in payload:
        raise ValueError("malformed proof: 'dataset' is missing")
    if not isinstance(kid, str):
        raise ValueError("malformed proof: 'kid' is missing or not a string")
    signed_fingerprint = machine.get("fingerprint")
    if not isinstance(signed_fingerprint, str):
        raise ValueError("malformed proof: 'machine.fingerprint' is missing")

    if not _same_uuid(account.get("id"), account_id, "account.id"):
        raise ProofMismatch("the proof is for a different account")
    if not _same_uuid(machine.get("id"), machine_id, "machine.id"):
        raise ProofMismatch("the proof is for a different machine")
    if not hmac.compare_digest(signed_fingerprint.encode("utf-8"), fingerprint.encode("utf-8")):
        raise FingerprintMismatch("the proof is bound to a different fingerprint")
    if license_id is not None and not _same_uuid(
        license_section.get("id"), license_id, "license.id"
    ):
        raise LicenseMismatch("the proof is for a different license")
    if product_id is not None and not _same_uuid(
        license_section.get("product_id"), product_id, "license.product_id"
    ):
        raise ProductMismatch("the proof is for a different product")

    suspended = license_section.get("suspended")
    if not isinstance(suspended, bool):
        raise ValueError("malformed proof: 'license.suspended' is missing or not a boolean")
    if suspended:
        raise LicenseSuspended("the proof says the license is suspended")

    if iat > reference + CLOCK_SKEW_TOLERANCE_SECONDS:
        raise ProofNotYetValid("the proof was issued in the future; the clock is likely wrong")
    if max_age != MAX_AGE_UNLIMITED and reference - iat > max_age:
        raise ProofTooOld("the proof is older than max_age")

    if dataset is not None and _canonical(payload["dataset"]) != _canonical(dataset):
        raise ProofMismatch("the proof's dataset is not the expected one")

    return VerifiedProofV3(
        payload=payload,
        iat=iat,
        kid=kid,
        license=license_section,
        dataset=payload["dataset"],
        key=key,
    )


def _parse_json(raw: bytes) -> object:
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValueError("malformed proof: payload is not valid JSON") from exc


def _unverified_proof_kid(payload_segment: str) -> str | None:
    """Read the claimed ``kid`` after every key has failed; ``None`` if unreadable."""
    try:
        payload = json.loads(_b64url_decode(payload_segment, "payload"))
    except (ValueError, RecursionError):
        return None
    kid = payload.get("kid") if isinstance(payload, dict) else None
    return kid if isinstance(kid, str) else None


@dataclass(frozen=True)
class ProofResult:
    """An offline proof as ``generate_offline_proof`` returns it, not yet verified.

    Attributes:
        raw: The ``meta.proof`` string (``v3.<payload>.<signature>``).
        account_id: Account UUID the proof is expected to be for.
        machine_id: Machine UUID the proof is expected to be for.
        fingerprint: Machine fingerprint the proof is expected to be bound to.
        dataset: The dataset that was sent in the generation request.
    """

    raw: str
    account_id: UUID
    machine_id: UUID
    fingerprint: str
    dataset: dict[str, Any]

    @classmethod
    def parse(
        cls,
        raw: str,
        *,
        account_id: UUID,
        machine_id: UUID,
        fingerprint: str,
        dataset: dict[str, Any],
    ) -> ProofResult:
        """Check the ``v3.`` shape and keep the expected identities beside it.

        Args:
            raw: The raw ``meta.proof`` string.
            account_id: Account UUID (not trusted from ``raw`` — supplied by the caller).
            machine_id: Machine UUID (likewise).
            fingerprint: Machine fingerprint (likewise).
            dataset: The dataset that was sent in the generation request.

        Returns:
            A parsed ``ProofResult``, not yet verified.

        Raises:
            ValueError: If ``raw`` is not shaped ``v3.<payload>.<4627-byte signature>``.
        """
        _split_proof_v3(raw)
        return cls(
            raw=raw,
            account_id=account_id,
            machine_id=machine_id,
            fingerprint=fingerprint,
            dataset=dataset,
        )

    def verify(
        self,
        key_set: SigningKeySet,
        *,
        max_age: MaxAge,
        license_id: UUID | str | None = None,
        product_id: UUID | str | None = None,
        now: int | None = None,
    ) -> VerifiedProofV3:
        """Verify this proof with :func:`verify_offline_proof_v3`.

        The account, machine, fingerprint and dataset are the ones this result
        was built with. See that function for the checks and what they raise.

        Args:
            key_set: Keys compiled into **your build**.
            max_age: Largest acceptable ``now - iat`` in seconds, or
                :data:`MAX_AGE_UNLIMITED`.
            license_id: If given, the licence the proof must be for.
            product_id: If given, the product the proof must be for.
            now: Trusted Unix time; defaults to the system clock.

        Returns:
            The verified proof.
        """
        return verify_offline_proof_v3(
            self.raw,
            key_set,
            account_id=self.account_id,
            machine_id=self.machine_id,
            fingerprint=self.fingerprint,
            max_age=max_age,
            license_id=license_id,
            product_id=product_id,
            dataset=self.dataset,
            now=now,
        )


__all__ = [
    "MAX_AGE_UNLIMITED",
    "PROOF_VERSION_PREFIX",
    "ProofResult",
    "VerifiedProofV3",
    "verify_offline_proof_v3",
]
