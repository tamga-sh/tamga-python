r"""Machine offline proof — air-gapped verification.

A lighter-weight alternative to full machine checkout for periodic "prove
this machine is still valid" pings in air-gapped environments.
``POST /machines/{id}/actions/generate-offline-proof`` always signs with
RSA-2048 PKCS#1 v1.5 / SHA-256, **regardless of the license's ``scheme``**
(unlike checkout, there is no scheme dispatch here). Response:
``meta.proof = "v1x0.<base64 signature>"``.

⚠️ **Byte-exact serialization gotcha**: it is tempting to assume the signed
bytes preserve the server source code's literal field order,
``{"account":..., "machine":..., "dataset":...}``. They do not. The server
builds the payload via ``serde_json::json!(...)``, and `serde_json::Map` is
`BTreeMap`-backed
(alphabetically sorted output at every nesting level) because neither the
server nor the Rust SDK enables serde_json's `preserve_order` feature
(confirmed: no `indexmap` next to `serde_json` in either `Cargo.lock`, and
the Rust SDK carries a matching
`payload_json_field_order_is_alphabetical_not_source_order` test, which this
SDK's own test suite mirrors). So despite the server's source code literally
writing ``{"account": ..., "machine": ..., "dataset": ...}``, the actual
signed bytes are alphabetically ordered: ``{"account":...,"dataset":...,
"machine":{"fingerprint":...,"id":...}}`` — note `dataset` before `machine`,
and `fingerprint` before `id`. This module therefore builds the payload with
``json.dumps(..., sort_keys=True, separators=(",", ":"), ensure_ascii=False)``,
which — like `serde_json::Value`'s `BTreeMap` — canonicalizes to alphabetical
order regardless of Python's (insertion-ordered) dict construction order.
``ensure_ascii=False`` is required too: `json.dumps`'s default would
``\uXXXX``-escape non-ASCII characters, which `serde_json` does not do — see
`build_proof_payload`'s docstring for the full explanation and the non-ASCII
regression test it points to.

**Prefer proof v2.** The server also returns ``meta.proof_v2``
(``"v2.<b64url payload>.<b64url Ed25519 signature>"``), verified by
:func:`verify_offline_proof_v2`. It binds the proof to a time (``iat``), to the
licence and its product, and to a verifier-chosen ``dataset`` nonce, and the
licence's ``suspended`` flag rides inside it. The v1x0 proof above has none of
that: it is a signature over ``(account, machine, dataset)`` that stays valid
forever and says nothing about the licence, so
:meth:`ProofResult.verify` is **deprecated** — keep it only to read proofs from
a server that predates ``proof_v2``.
"""

from __future__ import annotations

import base64
import binascii
import hmac
import json
import re
from dataclasses import dataclass
from typing import Any, Literal, Union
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
from tamga.crypto.ed25519 import verify as ed25519_verify
from tamga.crypto.rsa import verify_pkcs1v15
from tamga.models.signing_key import SigningKey

PROOF_VERSION_PREFIX: str = "v1x0."
"""Prefix on every ``meta.proof`` value, stripped before base64-decoding the signature."""


def build_proof_payload(
    account_id: UUID,
    machine_id: UUID,
    fingerprint: str,
    dataset: dict[str, Any],
) -> bytes:
    r"""Build the exact byte sequence the server signs for an offline proof.

    Must reproduce the server's ``serde_json::json!``-produced bytes for
    ``{"account":{"id":...},"machine":{"id":...,"fingerprint":...},
    "dataset":<dataset>}`` — which, because neither side enables
    `serde_json`'s `preserve_order` feature, canonicalizes to **alphabetical
    key order at every nesting level**, not the object's literal
    construction order. Built here via ``json.dumps(...,
    sort_keys=True, separators=(",", ":"), ensure_ascii=False)`` to match
    that canonicalization regardless of Python dict insertion order — see
    the module docstring's deviation note.

    ⚠️ **``ensure_ascii=False`` is required, not optional** (security-review
    finding, not just a style choice): ``json.dumps``'s default
    ``ensure_ascii=True`` would ``\uXXXX``-escape every non-ASCII code
    point, but ``serde_json`` emits raw UTF-8 bytes for non-ASCII characters
    (only control characters, ``"``, and ``\`` are escaped). Since
    ``dataset`` is arbitrary caller-supplied JSON, any dataset value
    containing non-ASCII text would otherwise produce a byte sequence that
    diverges from what the server actually signed, causing verification of
    a legitimate, untampered proof to fail. See
    ``test_build_proof_payload_matches_server_bytes_for_non_ascii_dataset``
    in ``tests/test_offline_proof.py`` for the regression test.

    Args:
        account_id: Owning account UUID.
        machine_id: The machine the proof is for.
        fingerprint: The machine's fingerprint.
        dataset: Arbitrary caller-supplied dataset (defaults to ``{}`` server-side).

    Returns:
        The exact UTF-8 byte sequence that was (or must be) signed.
    """
    payload = {
        "account": {"id": str(account_id)},
        "machine": {"id": str(machine_id), "fingerprint": fingerprint},
        "dataset": dataset,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


@dataclass(frozen=True)
class ProofResult:
    """A parsed offline proof, holding enough to rebuild and verify the signed message.

    Attributes:
        raw: The raw ``"v1x0.<base64 sig>"`` string as returned by the server.
        signature: The base64-decoded signature bytes (prefix already stripped).
        account_id: Account UUID used to (re)build the signed payload.
        machine_id: Machine UUID used to (re)build the signed payload.
        fingerprint: Machine fingerprint used to (re)build the signed payload.
        dataset: The dataset used to (re)build the signed payload.
        proof_v2: The server's ``meta.proof_v2`` string, when it sent one
            (``None`` from a server that predates it). Verify it with
            :func:`verify_offline_proof_v2`.
    """

    raw: str
    signature: bytes
    account_id: UUID
    machine_id: UUID
    fingerprint: str
    dataset: dict[str, Any]
    proof_v2: str | None = None

    @classmethod
    def parse(
        cls,
        raw: str,
        *,
        account_id: UUID,
        machine_id: UUID,
        fingerprint: str,
        dataset: dict[str, Any],
        proof_v2: str | None = None,
    ) -> ProofResult:
        """Strip the ``v1x0.`` prefix and base64-decode the remainder.

        Args:
            raw: The raw ``meta.proof`` string.
            account_id: Account UUID (not embedded in ``raw`` — supplied by the caller).
            machine_id: Machine UUID (not embedded in ``raw`` — supplied by the caller).
            fingerprint: Machine fingerprint (not embedded in ``raw`` — supplied by the caller).
            dataset: The dataset that was sent in the generation request.
            proof_v2: The ``meta.proof_v2`` string, if the server sent one.

        Returns:
            A parsed ``ProofResult``, not yet verified.

        Raises:
            ValueError: If ``raw`` doesn't start with ``PROOF_VERSION_PREFIX``
                or the remainder isn't valid base64.
        """
        if not raw.startswith(PROOF_VERSION_PREFIX):
            raise ValueError(
                f"malformed proof: expected {PROOF_VERSION_PREFIX!r} prefix, got {raw[:10]!r}..."
            )
        sig_b64 = raw[len(PROOF_VERSION_PREFIX) :]
        try:
            signature = base64.b64decode(sig_b64, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError("malformed proof: signature is not valid base64") from exc

        return cls(
            raw=raw,
            signature=signature,
            account_id=account_id,
            machine_id=machine_id,
            fingerprint=fingerprint,
            dataset=dataset,
            proof_v2=proof_v2,
        )

    def verify(self, public_key_pem_or_der: bytes) -> bool:
        """Verify this proof's signature against a rebuilt byte-exact payload.

        .. deprecated::
            The v1x0 proof carries **no time and no licence or product
            binding**: a proof generated once verifies forever, and it says
            nothing about whether the licence is suspended or expired. Use
            :func:`verify_offline_proof_v2` on :attr:`proof_v2` instead.

        Rebuilds the signed message via ``build_proof_payload`` using this
        instance's stored fields, then verifies with
        ``tamga.crypto.rsa.verify_pkcs1v15``.

        Args:
            public_key_pem_or_der: The account's RSA-2048 public key.

        Returns:
            Whether the signature is valid for the rebuilt payload.
        """
        payload = build_proof_payload(
            self.account_id, self.machine_id, self.fingerprint, self.dataset
        )
        return verify_pkcs1v15(public_key_pem_or_der, payload, self.signature)


MAX_AGE_UNLIMITED: Literal["unlimited"] = "unlimited"
"""Pass as ``max_age`` to accept a proof of any age. Deliberately a word, never ``None``/``0``."""

_PROOF_V2_PREFIX = "v2."
_B64URL_SEGMENT = re.compile(r"[A-Za-z0-9_-]+")

MaxAge = Union[int, Literal["unlimited"]]


@dataclass(frozen=True)
class VerifiedProofV2:
    """An offline proof v2 whose signature and claims verified.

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


def _split_proof_v2(proof: str) -> tuple[str, bytes]:
    """Check the ``v2.<payload>.<signature>`` shape; return the middle segment and the signature."""
    if not proof.startswith(_PROOF_V2_PREFIX):
        raise ValueError("malformed proof: expected the 'v2.' prefix")
    parts = proof[len(_PROOF_V2_PREFIX) :].split(".")
    if len(parts) != 2 or not all(parts):
        raise ValueError("malformed proof: expected exactly 'v2.<payload>.<signature>'")
    payload_segment, signature_segment = parts
    if not _B64URL_SEGMENT.fullmatch(payload_segment):
        raise ValueError("malformed proof: payload is not unpadded base64url")
    return payload_segment, _b64url_decode(signature_segment, "signature")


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


def verify_offline_proof_v2(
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
) -> VerifiedProofV2:
    """Verify an offline proof v2 (``meta.proof_v2``).

    Steps, in order: format; Ed25519 signature over the **ASCII bytes of the
    middle segment, before it is decoded**; decode and parse; ``v == 2``; the
    signed account, machine and fingerprint equal the expected ones; optionally
    the signed licence and product do; a suspended licence; ``iat`` not in the
    future; ``iat`` not older than ``max_age``; optionally the signed ``dataset``
    deep-equals the one you sent.

    Send a fresh random ``dataset`` nonce with every generation request and pass
    it back here, so a captured proof cannot be replayed to answer a new
    challenge. ``max_age`` is required because a proof with no age limit is
    valid for as long as anyone holds it.

    Args:
        proof: The ``proof_v2`` string.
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

    payload_segment, signature = _split_proof_v2(proof)

    # Signature first, over the segment's ASCII bytes: nothing is decoded or parsed
    # until it is authenticated. The payload's own `kid` is read only after every
    # key failed, to tell a stale key set from a forgery (see key_set.py).
    message = payload_segment.encode("ascii")

    def verify(public_key: bytes) -> bool:
        return ed25519_verify(public_key, message, signature)

    key, _ = _resolve_signing_key(key_set, verify, lambda: _unverified_proof_kid(payload_segment))

    payload = _object(_parse_json(_b64url_decode(payload_segment, "payload")), "payload")
    if payload.get("v") != 2 or isinstance(payload.get("v"), bool):
        raise ValueError("malformed proof: unsupported payload version (expected v == 2)")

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

    return VerifiedProofV2(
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


__all__ = [
    "MAX_AGE_UNLIMITED",
    "PROOF_VERSION_PREFIX",
    "ProofResult",
    "VerifiedProofV2",
    "build_proof_payload",
    "verify_offline_proof_v2",
]
