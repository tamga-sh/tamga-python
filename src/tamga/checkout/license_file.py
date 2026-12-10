"""``.lic`` offline license file parsing and verification.

File format::

    -----BEGIN LICENSE FILE-----
    <base64 of JSON: {"enc": "<base64>", "sig": "<base64 4627-byte signature>", "alg": "<string>"}>
    -----END LICENSE FILE-----

``alg`` is exactly ``"base64+ml-dsa-87"`` (plain) or
``"aes-256-gcm+ml-dsa-87"`` (encrypted). The signature is pure ML-DSA-87
(FIPS 204, 4627 bytes) under the context string ``tamga/license-file/v1``, made
with the account's one active key; there is no per-licence scheme. The
context is fixed by the caller's choice of :class:`LicenseFile`, never read from
the file: the ``BEGIN`` label sits outside the signed bytes, so it is only
required to read ``LICENSE FILE`` (anything else is refused at parse time), and
a genuine machine file fails here both on its label and on its signature.
Any other ``alg`` --
including every ``ed25519``, ``rsa-*``, ``ecdsa-*`` and ``+v2`` value an
older server issued -- is refused, never verified under a fallback.

**The signed claims.** ``iat``/``exp``/``jti``/``kid`` live inside the signed
bytes, and this module enforces ``exp``. The ``ttl``/``expiry`` the JSON:API
envelope around the certificate reports are not signed: the client is the
attacker, so any check built on the envelope is bypassed by simply keeping the
raw ``certificate`` string.

**Key rotation.** ``verify(public_key)`` takes one key, so a file signed before
the account rotated its signing key fails with exactly the error a forgery
produces. :meth:`LicenseFile.verify_with_key_set` takes the set of keys the
account has held instead, selects by the signed ``kid`` claim these files have
always carried, and separates "your key set is stale" from "this file was
tampered with" -- see ``tamga.checkout.key_set``.

⚠️ **The single most important trap in this SDK**: the signature covers
``enc``'s ASCII/UTF-8 bytes -- the base64 **string itself**
(``enc.encode("ascii")``) -- NOT the bytes you get from
``base64.b64decode(enc)``. Get this backwards and every signature will fail
to verify even though the key and data are both correct.
"""

from __future__ import annotations

import hmac
import json
import re
from collections.abc import Collection
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from cryptography.exceptions import InvalidSignature, InvalidTag

from tamga.checkout._envelope import b64decode_strict, parse_certificate_envelope
from tamga.checkout.errors import (
    EncryptionRequired,
    EntitlementsMissing,
    EntitlementsUnavailable,
    ExpiryRequired,
    FileNotYetValid,
    LicenseExpired,
    LicenseKeyMismatch,
    LicenseSuspended,
    OfflineVerificationError,
    PolicyMismatch,
    ProductMismatch,
)
from tamga.checkout.key_set import (
    SigningKeySet,
    _resolve_signing_key,
)
from tamga.checkout.options import LicenseVerifyOptions, normalize_uuids
from tamga.crypto.aes_gcm import decrypt as aes_gcm_decrypt
from tamga.crypto.hkdf import derive_license_file_key
from tamga.crypto.ml_dsa import LICENSE_FILE_CONTEXT
from tamga.crypto.ml_dsa import verify as ml_dsa_verify
from tamga.models.license import LicenseResource
from tamga.models.signing_key import SigningKey

PEM_HEADER: str = "-----BEGIN LICENSE FILE-----"
PEM_FOOTER: str = "-----END LICENSE FILE-----"

ALG_PLAIN: str = "base64+ml-dsa-87"
ALG_ENCRYPTED: str = "aes-256-gcm+ml-dsa-87"
VALID_ALGORITHMS: frozenset[str] = frozenset({ALG_PLAIN, ALG_ENCRYPTED})

_NONCE_LENGTH = 12
_GCM_TAG_LENGTH = 16

CLOCK_SKEW_TOLERANCE_SECONDS: int = 60
"""How much clock skew to tolerate when checking ``exp``.

Deliberately small. The client's clock is under the attacker's control, so a
generous allowance is just a free extension on every expired file; this covers
ordinary NTP drift and nothing more.
"""


def _require_valid_alg(alg: str) -> None:
    """Refuse any ``alg`` that is not exactly one of the two ML-DSA-87 values."""
    if alg not in VALID_ALGORITHMS:
        raise ValueError(
            f"unsupported license file algorithm: {alg!r} "
            f"(expected one of {sorted(VALID_ALGORITHMS)})"
        )


class LicenseFileExpired(OfflineVerificationError):
    """The file's signature verified, but its signed ``exp`` claim has passed.

    Distinct from a signature failure on purpose: a caller that cannot tell
    "expired" from "forged" either warns the user about tampering when their
    trial merely ended, or treats a forgery as a renewal prompt.

    Machine files carry the same signed ``meta.exp`` claim and reuse this
    outcome through the
    ``tamga.checkout.machine_file.MachineFileExpired`` subclass, so a single
    ``except LicenseFileExpired:`` covers both offline file types.

    Attributes:
        exp: The signed ``exp`` claim that failed the check.
        license: The verified license, when raised from a ``.lic`` file, so an
            application with a grace period can keep reading the signed limits.
            Product and policy are checked first, so a licence of another
            product never reaches a grace-period handler.
        claims: The verified signed claims.
    """

    code = "FILE_EXPIRED"

    def __init__(
        self,
        exp: int,
        *,
        file_kind: str = "license file",
        license: LicenseResource | None = None,
        claims: LicenseFileClaims | None = None,
    ) -> None:
        """Initialize with the signed ``exp`` claim (Unix timestamp) that failed the check.

        Args:
            exp: The signed ``exp`` claim that failed the check.
            file_kind: Human-readable file type used in the message. Only the
                ``MachineFileExpired`` subclass overrides it; the default
                keeps this class's own message unchanged.
            license: The verified license, when known.
            claims: The verified claims, when known.
        """
        super().__init__(f"{file_kind} expired at unix timestamp {exp}")
        self.exp = exp
        self.license = license
        self.claims = claims


@dataclass(frozen=True)
class LicenseFileClaims:
    """The claims carried *inside* the signed bytes.

    These are the point of the signed format: unlike the response envelope, they cannot
    be edited by whoever holds the file.

    Attributes:
        iat: Issued-at, seconds since the Unix epoch.
        exp: Expiry, seconds since the Unix epoch. ``None`` means the file
            never expires (checkout was made without a ``ttl``).
        jti: Unique per checkout — usable for replay detection.
        kid: Identifies the signing key, so a file survives a key rotation.
    """

    iat: int
    jti: str
    kid: str
    exp: int | None = None


@dataclass(frozen=True)
class VerifiedLicenseFile:
    """A ``.lic`` file that verified, and the key it verified under.

    Returned by :meth:`LicenseFile.verify_with_key_set`. A dataclass rather than
    a tuple so a later addition here does not break every call site.

    Attributes:
        license: The verified, embedded license.
        claims: The signed claims that travelled inside the signature.
        key: The key the signature verified under. Worth inspecting:
            ``key.is_retired`` means the file is authentic and was issued before
            the account's last rotation.
    """

    license: LicenseResource
    claims: LicenseFileClaims
    key: SigningKey

    @property
    def raw_payload(self) -> dict[str, Any]:
        """The verified, decrypted payload exactly as signed (``{"data": ..., "meta": ...}``).

        Read a signed field this SDK does not model from here rather than from
        anything unsigned; a field added to the payload later is never lost.
        """
        return self.license.raw if self.license.raw is not None else {}


@dataclass(frozen=True)
class LicenseFile:
    """A parsed (but not yet verified) ``.lic`` file.

    Attributes:
        enc: The base64 payload string, exactly as it appeared in the file.
            This is the value whose ASCII bytes were signed — see the module
            docstring's signing-message gotcha.
        sig: The base64-decoded raw signature bytes.
        alg: One of ``ALG_PLAIN`` or ``ALG_ENCRYPTED``.
    """

    enc: str = field(repr=False)
    sig: bytes
    alg: str
    expiry: str | None = None
    """ISO 8601 expiry timestamp, if known. Not embedded in the signed ``.lic``
    bytes themselves — only present when this ``LicenseFile`` was built from a
    ``POST`` checkout's ``LicenseFileResource.expiry`` (see ``TamgaClient``).
    A ``LicenseFile`` parsed directly from raw ``GET``-checkout bytes (which
    carry no expiry metadata in-band) leaves this ``None``.
    """

    @classmethod
    def parse(cls, certificate: str) -> LicenseFile:
        """Parse a ``.lic`` certificate string into its structured form.

        Steps: strip the ``BEGIN``/``END LICENSE FILE`` PEM markers ->
        base64-decode the body -> parse the inner ``{enc, sig, alg}`` JSON ->
        base64-decode ``sig`` -> validate ``alg`` is one of
        ``VALID_ALGORITHMS``.

        Args:
            certificate: The full ``.lic`` file contents, including PEM markers.

        Returns:
            A parsed, not-yet-verified ``LicenseFile``.

        Raises:
            ValueError: On malformed PEM markers, invalid base64, invalid
                JSON, or an unrecognized ``alg`` value. Raised as a clear
                parse error, not a raw exception from an inner decode step.
        """
        enc, sig_bytes, alg = parse_certificate_envelope(certificate, PEM_HEADER, PEM_FOOTER)
        _require_valid_alg(alg)
        return cls(enc=enc, sig=sig_bytes, alg=alg)

    def verify(
        self,
        public_key: bytes,
        license_key: str | None = None,
        now: int | None = None,
        *,
        options: LicenseVerifyOptions | None = None,
    ) -> LicenseResource:
        """Run the full verification pipeline and return the embedded license.

        Pipeline: ML-DSA-87-verify ``sig`` against ``self.enc``'s ASCII bytes
        using ``public_key`` -> base64-decode ``self.enc`` -> if
        ``self.alg == ALG_ENCRYPTED``, derive the AES key with HKDF and
        AES-256-GCM-open the payload -> parse the resulting bytes as
        ``{"data": <LicenseResource>, "meta": <claims>}`` -> product/policy ->
        **enforce** ``meta.exp``/``iat``, then the licence's state.

        The signature only establishes that the file is authentic. Without the
        expiry check, verifying it would say nothing about whether it is still
        valid.

        Args:
            public_key: The account's public key, SubjectPublicKeyInfo DER (the
                decoded 2614 bytes of ``mlDsa87PublicKey`` / ``publicKey``).
            license_key: The license's raw key string. Required only if
                ``self.alg == ALG_ENCRYPTED``.
            now: Current Unix timestamp. Defaults to the system clock. Pass a
                server-supplied timestamp instead if you are defending against
                a user winding their clock back to revive an expired file.
            options: What the application will accept — product, policy,
                encryption, expiry, licence state, entitlements. ``None`` still
                applies the defaults (``enforce_license_state=True``); see
                :class:`~tamga.checkout.options.LicenseVerifyOptions`.

        Returns:
            The verified, embedded ``LicenseResource``.

        Raises:
            cryptography.exceptions.InvalidSignature: If ML-DSA-87 verification fails.
            cryptography.exceptions.InvalidTag: If AES-256-GCM authentication fails.
            LicenseFileExpired: If the file is authentic but its signed
                ``exp`` claim has passed (beyond the 60s skew tolerance).
            ValueError: If the file is encrypted but no ``license_key`` was
                supplied, or the payload is malformed / missing its signed
                ``meta`` claims.
        """
        license, _ = self._verify(public_key, license_key, now, options)
        return license

    def verify_with_claims(
        self,
        public_key: bytes,
        license_key: str | None = None,
        now: int | None = None,
        *,
        options: LicenseVerifyOptions | None = None,
    ) -> tuple[LicenseResource, LicenseFileClaims]:
        """As :meth:`verify`, also returning the signed claims.

        Use this when you want ``jti`` for replay detection or ``kid`` for
        key-rotation bookkeeping. Expiry is enforced either way — it is not
        opt-in.

        Args:
            public_key: The account's public key, SubjectPublicKeyInfo DER (the
                decoded 2614 bytes of ``mlDsa87PublicKey`` / ``publicKey``).
            license_key: The license's raw key string. Required only if
                ``self.alg == ALG_ENCRYPTED``.
            now: Current Unix timestamp; see :meth:`verify`.
            options: Acceptance rules; see :meth:`verify`.

        Returns:
            ``(license, claims)`` — the verified ``LicenseResource`` and the
            signed ``iat``/``exp``/``jti``/``kid`` claims that travelled
            inside the signature.
        """
        return self._verify(public_key, license_key, now, options)

    def verify_with_key_set(
        self,
        key_set: SigningKeySet,
        license_key: str | None = None,
        now: int | None = None,
        *,
        options: LicenseVerifyOptions | None = None,
    ) -> VerifiedLicenseFile:
        """As :meth:`verify_with_claims`, against a whole key set instead of one key.

        **The reason to prefer this.** An account can rotate its signing
        key, and a file signed before the rotation is still authentic — but
        against the single current key it fails with exactly the error a forgery
        produces, and the caller cannot tell "my keys are stale" from "refuse
        this customer". Given the set of keys the account has held, this returns
        the file *and* the key it verified under, and a file naming a key the set
        does not hold raises
        :class:`tamga.checkout.key_set.UnknownSigningKeyError` rather than
        ``InvalidSignature``.

        This applies to every ``.lic`` file without qualification: the ``kid`` a
        file carries always names the key that signed it.

        Everything else is identical to :meth:`verify_with_claims`, which does
        the actual work once a key is chosen: the signature must pass, the
        payload is decrypted or plain-decoded, and the signed ``exp`` claim is
        enforced. (The winning key's signature is checked twice — once to select
        it, once inside the shared pipeline. That is one extra ML-DSA-87
        verification, in exchange for there being exactly one verification
        pipeline rather than two that can drift.)

        Args:
            key_set: The keys the caller trusts. From
                ``TamgaClient.accounts.signing_key_set()``, or pinned with
                ``SigningKeySet.from_public_keys`` — see that method for why the
                offline case usually cannot use the endpoint.
            license_key: The license's raw key string. Required only if
                ``self.alg == ALG_ENCRYPTED``.
            now: Current Unix timestamp; see :meth:`verify`.
            options: Acceptance rules; see :meth:`verify`.

        Returns:
            The verified license, its signed claims, and the key it verified
            under. Inspect ``key.is_retired``: a file that only verifies under a
            retired key is authentic and was issued before the account's last
            rotation, so whatever hands these out is due a fresh checkout.

        Raises:
            tamga.checkout.key_set.NoUsableSigningKeyError: If the set holds no
                usable ML-DSA-87 key.
            tamga.checkout.key_set.UnknownSigningKeyError: If the file names a
                key the set does not hold. **Not a forgery** — update the
                application so its compiled-in key set holds the new key. Do not
                fetch a set at runtime and merge it in; only a vendor backend
                may re-fetch.
            cryptography.exceptions.InvalidSignature: If the key the file names
                *is* in the set and the signature still fails. This one really
                does mean forged or corrupt.
            LicenseFileExpired: If the file is authentic but its signed ``exp``
                claim has passed.
            ValueError: Exactly as :meth:`verify_with_claims` — every error above
                except ``InvalidSignature`` is a ``ValueError`` subclass.
        """
        # Encode once, and outside the per-key callback: a non-ASCII `enc` must
        # fail the same way whatever the key set holds, and `_resolve_signing_key`
        # documents its `verify` callback as non-raising.
        _require_valid_alg(self.alg)
        message_bytes = self.enc.encode("ascii")
        key, public_key_bytes = _resolve_signing_key(
            key_set,
            lambda public_key: ml_dsa_verify(
                public_key, message_bytes, self.sig, context=LICENSE_FILE_CONTEXT
            ),
            lambda: self._unverified_kid(license_key),
        )
        license, claims = self._verify(public_key_bytes, license_key, now, options)
        return VerifiedLicenseFile(license=license, claims=claims, key=key)

    def _verify(
        self,
        public_key: bytes,
        license_key: str | None,
        now: int | None,
        options: LicenseVerifyOptions | None = None,
    ) -> tuple[LicenseResource, LicenseFileClaims]:
        """Shared verification pipeline behind :meth:`verify`/:meth:`verify_with_claims`.

        ``verify_with_claims`` used to call ``verify`` and then decode,
        derive the HKDF key and AES-GCM-open the payload a *second* time to
        get at the claims — two decrypts and an ``assert license_key is not
        None`` that ``python -O`` strips, for one file. Running the pipeline
        once mirrors ``tamga.checkout.machine_file.MachineFile._verify`` and
        removes both. Flagged LOW by the mandatory security-reviewer pass.
        """
        opts = options if options is not None else LicenseVerifyOptions()
        reference = _reference_time(now)

        # Re-validate rather than trusting `parse()` to have run: this dataclass is
        # constructible directly, and an unrecognised `alg` must never be read as "plain".
        _require_valid_alg(self.alg)

        # 1. Signature. ⚠️ Sign over `self.enc`'s ASCII/UTF-8 STRING bytes, never
        # `base64.b64decode(self.enc)` — see module docstring.
        message_bytes = self.enc.encode("ascii")
        if not ml_dsa_verify(public_key, message_bytes, self.sig, context=LICENSE_FILE_CONTEXT):
            raise InvalidSignature("license file signature verification failed")

        # 2. Encryption requirement. `alg` is not signed, but it only selects the
        # decode path: a plain file cannot be made to look encrypted, so a
        # corrupted `alg` fails to decrypt rather than passing this gate.
        if opts.require_encrypted and self.alg != ALG_ENCRYPTED:
            raise EncryptionRequired("a plain license file was refused: require_encrypted is set")

        # 3. Decrypt / decode.
        plaintext = self._decode_payload(license_key)

        # 4. Payload shape. SECURITY/robustness: without this wrapping, a
        # malformed plain payload leaks a raw json.JSONDecodeError/KeyError from
        # deep inside verify() instead of a documented, catchable ValueError.
        # Found via audit; see tests/test_checkout_hardening.py.
        try:
            parsed = json.loads(plaintext)
        except json.JSONDecodeError as exc:
            raise ValueError("malformed license file: decrypted payload is not valid JSON") from exc
        try:
            data = parsed["data"]
        except (KeyError, TypeError) as exc:
            raise ValueError("malformed license file: payload is missing the 'data' key") from exc

        claims = _parse_claims(parsed)
        resource = _license_resource_from(data, raw=parsed)

        # 5. A plain file embeds the key in readable base64, so the caller's key
        # must match it. (An encrypted file already proved the key by decrypting.)
        if self.alg != ALG_ENCRYPTED and license_key is not None:
            embedded = resource.attributes.get("key")
            if embedded is not None and not _constant_time_equals(str(embedded), license_key):
                raise LicenseKeyMismatch(
                    "the license file embeds a different license key than the one supplied"
                )

        # 6. Product / policy. Before anything that carries the licence: an expired or
        # suspended file of another product must be PRODUCT_MISMATCH, never an error a
        # grace-period handler would receive the foreign licence from.
        _enforce_product_and_policy(resource, opts)

        # 7. exp / iat. From here on the errors carry the (now trusted) licence.
        _enforce_expiry(claims, reference, license=resource)
        if opts.require_expiry and claims.exp is None:
            raise ExpiryRequired("the license file carries no signed exp and require_expiry is set")
        _enforce_not_before(claims, reference, file_kind="license file")

        # 8. Licence state.
        if opts.enforce_license_state:
            _enforce_license_state(resource, claims, reference)

        # 9. Entitlements.
        if opts.required_entitlements:
            _enforce_entitlements(resource, opts.required_entitlements)

        return resource, claims

    def _decode_payload(self, license_key: str | None) -> bytes:
        """Base64-decode ``enc`` and, if the file is encrypted, AES-256-GCM-open it.

        Split out of :meth:`_verify` so :meth:`_unverified_kid` runs the exact
        same steps rather than a second, drifting copy of them. It performs no
        authentication of its own beyond AES-GCM's tag, so **every caller is
        responsible for the ordering rule**: :meth:`_verify` calls it only after
        the signature has passed, and :meth:`_unverified_kid` only after
        every key in a set has already failed and the result can no longer be
        turned into a resource.

        Raises:
            ValueError: If the payload is not valid base64, or the file is
                encrypted and no ``license_key`` was supplied, or the payload is
                too short to hold a nonce and a GCM tag.
            cryptography.exceptions.InvalidTag: If AES-256-GCM authentication fails.
        """
        # Strict about the alphabet, matching every other decode on these two
        # paths. Nothing legitimate is lost on the verified path: the signature
        # covers `enc`'s exact ASCII bytes, so an `enc` that reaches here has
        # already been proven byte-identical to what the server emitted — which
        # is plain base64. The lax decode this replaces silently dropped stray
        # characters, the same laxity that hid the machine-file
        # `<nonce_b64>.<cipher_b64>` misreading for two years. Flagged LOW by
        # the security-reviewer pass.
        payload_bytes = b64decode_strict(self.enc, "payload", file_kind="license file")

        if self.alg != ALG_ENCRYPTED:
            return payload_bytes

        if license_key is None:
            raise ValueError("license_key is required to decrypt an encrypted license file")
        if len(payload_bytes) < _NONCE_LENGTH + _GCM_TAG_LENGTH:
            raise ValueError(
                "malformed encrypted license file payload: too short to "
                f"contain a {_NONCE_LENGTH}-byte nonce and {_GCM_TAG_LENGTH}-byte GCM tag"
            )
        nonce = payload_bytes[:_NONCE_LENGTH]
        ciphertext_and_tag = payload_bytes[_NONCE_LENGTH:]
        key = derive_license_file_key(license_key)
        return aes_gcm_decrypt(key, nonce, ciphertext_and_tag)

    def _unverified_kid(self, license_key: str | None) -> str | None:
        """Read the ``kid`` claim **without** verifying the signature.

        Only ever called by :meth:`verify_with_key_set`, and only once every key
        in the set has already failed — at which point the file is known not to
        be authentic under anything the caller trusts, and this value chooses
        between two error labels and is used for nothing else. Nothing is parsed
        out of the payload beyond it and no resource is built from it. See
        ``tamga.checkout.key_set``'s module docstring for why the ordering is
        this way round.

        Returns:
            The claimed ``kid``, or ``None`` if the payload cannot be reached or
            carries no readable claims at all — which the caller treats as an
            ordinary signature failure.
        """
        try:
            return _parse_claims(json.loads(self._decode_payload(license_key))).kid
        # RecursionError: the payload is unauthenticated here and json.loads recurses on
        # nesting; ValueError covers the malformed-payload/missing-license-key paths and
        # json.JSONDecodeError (a ValueError subclass); InvalidTag covers a
        # payload that will not decrypt. Deliberately not a bare `except`: an
        # unexpected exception here is a bug worth surfacing, not a `kid` that
        # happens to be unreadable.
        except (ValueError, InvalidTag, RecursionError):
            return None

    def is_expired(self, as_of: datetime | None = None) -> bool:
        """Check the unsigned ``expiry`` metadata field.

        Advisory only, and **not** the expiry check that matters: this reads
        the ``expiry`` a ``POST`` checkout echoed back beside the
        certificate, which lives outside the signature and is never
        re-checked by the server on any later validation. The enforced copy
        is the signed ``meta.exp`` claim inside the certificate, which
        :meth:`verify` rejects on — that enforcement is not opt-in and does
        not need this method.

        Useful for showing a renewal prompt before a file actually lapses,
        without re-running verification.

        Args:
            as_of: Reference time to compare against; defaults to now (UTC).

        Returns:
            Whether the file's ``expiry`` metadata is in the past relative
            to ``as_of``. ``False`` if ``self.expiry`` is unknown (e.g. this
            ``LicenseFile`` was parsed directly from raw ``GET``-checkout
            bytes, which carry no expiry metadata in-band) — there is
            nothing to compare against, so this is not treated as expired.
        """
        if self.expiry is None:
            return False
        reference = as_of if as_of is not None else datetime.now(timezone.utc)
        # A timezone-naive as_of (e.g. the very natural datetime.now(), with
        # no tz argument) would otherwise raise "TypeError: can't compare
        # offset-naive and offset-aware datetimes" -- the docstring says
        # "defaults to now (UTC)" without stating a caller-supplied as_of
        # must also be tz-aware, so treat a naive value as already being in
        # UTC rather than raising. Found via audit; see
        # tests/test_checkout_hardening.py.
        if reference.tzinfo is None:
            reference = reference.replace(tzinfo=timezone.utc)
        expiry_dt = datetime.fromisoformat(self.expiry.replace("Z", "+00:00"))
        return expiry_dt < reference


def _license_resource_from(data: object, *, raw: dict[str, Any] | None = None) -> LicenseResource:
    """Build a ``LicenseResource`` from an already-verified payload's ``data``.

    Every access here used to be a bare subscript or an unchecked
    ``.get``: a ``data`` that is not an object raised ``TypeError``, a
    missing ``id``/``type`` raised ``KeyError``, and a non-object
    ``attributes``/``relationships`` was stored as-is despite both fields
    being declared ``dict[str, Any]`` — so the caller's first
    ``license.attributes[...]`` blew up instead. None of those are in
    :meth:`LicenseFile.verify`'s documented ``Raises:``, so a caller written
    as the documented ``except (ValueError, LicenseFileExpired):`` missed
    the rejection. All of it sits behind a valid signature, so this is a
    contract gap rather than a bypass; ``tamga.checkout.machine_file``
    carries the mirror-image guard for the same reason.

    ``product_id`` and ``policy_id`` are required: the server signs them into
    every checkout, and a file without them cannot be bound to a product, which
    is the whole reason the check exists. Their absence is a payload error, not
    "unknown".

    Args:
        data: The payload's ``data`` member, post signature verification.
        raw: The whole decoded payload, kept on the resource for callers who
            need a signed field this SDK does not model.

    Returns:
        The parsed resource.

    Raises:
        ValueError: If ``data`` is not an object, is missing ``id``/``type``,
            carries a non-object ``attributes``/``relationships``, or lacks a
            well-formed ``product_id``/``policy_id``.
    """
    if not isinstance(data, dict):
        raise ValueError("malformed license file: payload's 'data' is not a JSON object")
    for key in ("id", "type"):
        if key not in data:
            raise ValueError(f"malformed license file: payload's 'data' is missing {key!r}")
    members = {}
    for key in ("attributes", "relationships"):
        value = data.get(key)
        if value is None:
            value = {}
        if not isinstance(value, dict):
            raise ValueError(f"malformed license file: payload's 'data.{key}' is not a JSON object")
        members[key] = value
    for key in ("product_id", "policy_id"):
        if not _is_uuid_string(members["attributes"].get(key)):
            raise ValueError(
                f"malformed license file: payload's 'data.attributes.{key}' is missing "
                "or not a UUID"
            )
    return LicenseResource(
        id=data["id"],
        type=data["type"],
        attributes=members["attributes"],
        relationships=members["relationships"],
        raw=raw,
    )


def _parse_claims(parsed: object, *, file_kind: str = "license file") -> LicenseFileClaims:
    """Pull the signed ``meta`` claims out of a decoded payload.

    A payload with no ``meta`` is a v1 file. The ``alg`` gate should have
    caught it already; this is the second line, so a file cannot reach the
    expiry check with nothing to check.

    Shared with ``tamga.checkout.machine_file``: the server builds a machine
    file's ``meta`` from the very same ``LicenseFileClaims`` struct, so both
    file types parse identically and only the wording of the error differs.

    Args:
        parsed: The decoded (and already signature-verified) payload.
        file_kind: Human-readable file type used in error messages.

    Returns:
        The parsed claims.

    Raises:
        ValueError: If ``meta`` is absent or malformed.
    """
    if not isinstance(parsed, dict):
        raise ValueError(f"malformed {file_kind}: payload is not a JSON object")
    meta = parsed.get("meta")
    if not isinstance(meta, dict):
        raise ValueError(
            f"malformed {file_kind}: payload is missing the signed 'meta' claims "
            "(this looks like a file issued before the claims were signed)"
        )
    try:
        return LicenseFileClaims(
            iat=int(meta["iat"]),
            jti=str(meta["jti"]),
            kid=str(meta["kid"]),
            exp=int(meta["exp"]) if meta.get("exp") is not None else None,
        )
    # OverflowError is in the tuple because json.loads accepts the non-standard
    # `Infinity`/`-Infinity` tokens by default, and int(float("inf")) raises it
    # rather than ValueError -- which would escape every documented `Raises:
    # ValueError` on the two verify() methods. (NaN already lands on ValueError.)
    # Found by the security-reviewer pass on the machine-file v2 work.
    except (KeyError, TypeError, ValueError, OverflowError) as exc:
        raise ValueError(f"malformed {file_kind}: bad 'meta' claims ({exc})") from exc


def _enforce_expiry(
    claims: LicenseFileClaims,
    now: int | None,
    *,
    expired_error: type[LicenseFileExpired] = LicenseFileExpired,
    **verified: Any,
) -> None:
    """Reject a file whose signed ``exp`` has passed.

    ``exp`` is optional by design — a checkout made without a ``ttl`` produces
    a file that genuinely never expires — so an absent claim is not an error
    here; ``require_expiry`` is how a caller turns it into one.

    Args:
        claims: The signed claims taken from the verified payload.
        now: Caller-supplied Unix timestamp, or ``None`` to read the local
            clock. The local clock is attacker-controlled, hence the hatch.
        expired_error: Which ``LicenseFileExpired`` (sub)class to raise, so
            machine files surface the same outcome under their own name.
        **verified: The already-authenticated resource (``license=`` or
            ``machine=``), attached to the raised error.
    """
    if claims.exp is None:
        return
    reference = _reference_time(now)
    if reference - CLOCK_SKEW_TOLERANCE_SECONDS > claims.exp:
        raise expired_error(claims.exp, claims=claims, **verified)


def _reference_time(now: int | None) -> int:
    """The caller's clock if given, else the system clock, as Unix seconds."""
    return now if now is not None else int(datetime.now(timezone.utc).timestamp())


def _enforce_not_before(claims: LicenseFileClaims, now: int, *, file_kind: str) -> None:
    """Reject a file issued in the future — the signal that the clock was wound back.

    ``exp`` alone cannot catch rollback: wind the clock to before ``exp`` and an
    expired file is valid again. A file whose ``iat`` is ahead of the clock was
    issued "tomorrow", so the clock is wrong, not the file.
    """
    if claims.iat > now + CLOCK_SKEW_TOLERANCE_SECONDS:
        raise FileNotYetValid(
            f"{file_kind} was issued in the future (iat {claims.iat} is ahead of the "
            "clock); the system clock is likely wrong"
        )


def _constant_time_equals(left: str, right: str) -> bool:
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))


def _is_uuid_string(value: object) -> bool:
    if not isinstance(value, str):
        return False
    try:
        UUID(value)
    except ValueError:
        return False
    return True


def _uuid_of(value: object, what: str) -> UUID:
    try:
        return UUID(str(value))
    except ValueError as exc:
        raise ValueError(f"malformed license file: {what} is not a UUID") from exc


def _enforce_product_and_policy(resource: LicenseResource, opts: LicenseVerifyOptions) -> None:
    if opts.expected_product_id is not None:
        expected = _uuid_of(opts.expected_product_id, "expected_product_id")
        if _uuid_of(resource.attributes.get("product_id"), "product_id") != expected:
            raise ProductMismatch("the license belongs to a different product than expected")
    allowed = normalize_uuids(opts.expected_policy_ids)
    if (
        allowed is not None
        and _uuid_of(resource.attributes.get("policy_id"), "policy_id") not in allowed
    ):
        raise PolicyMismatch("the license is under a policy that is not in expected_policy_ids")


_RFC3339 = re.compile(
    r"(\d{4})-(\d{2})-(\d{2})[Tt ](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(Z|z|[+-]\d{2}:\d{2})"
)


def parse_rfc3339_to_unix(value: str) -> int:
    """Whole Unix seconds for an RFC 3339 timestamp (fraction dropped).

    ``fromisoformat`` rejects ``Z`` before Python 3.11 and fractions that are not 3 or
    6 digits, so this does not delegate to it.

    Raises:
        ValueError: If ``value`` is not an RFC 3339 timestamp.
    """
    match = _RFC3339.fullmatch(value)
    if match is None:
        raise ValueError(f"not an RFC 3339 timestamp: {value!r}")
    year, month, day, hour, minute, second, zone = match.groups()
    offset_seconds = 0
    if zone not in ("Z", "z"):
        sign = 1 if zone[0] == "+" else -1
        offset_seconds = sign * (int(zone[1:3]) * 3600 + int(zone[4:6]) * 60)
    moment = datetime(
        int(year), int(month), int(day), int(hour), int(minute), int(second), tzinfo=timezone.utc
    )
    return int(moment.timestamp()) - offset_seconds


def _enforce_license_state(resource: LicenseResource, claims: LicenseFileClaims, now: int) -> None:
    """Reject a suspended licence or one whose own ``expiry`` has passed.

    Both errors carry the verified licence: an application with a grace period
    catches them and keeps reading the signed limits.
    """
    suspended = resource.attributes.get("suspended")
    if suspended is not None and not isinstance(suspended, bool):
        raise ValueError("malformed license file: 'data.attributes.suspended' is not a boolean")
    if suspended:
        raise LicenseSuspended("the license is suspended", license=resource, claims=claims)
    expiry = resource.attributes.get("expiry")
    if expiry is None:
        return
    if not isinstance(expiry, str):
        raise ValueError("malformed license file: 'data.attributes.expiry' is not a string")
    try:
        expiry_ts = parse_rfc3339_to_unix(expiry)
    except ValueError as exc:
        raise ValueError(
            "malformed license file: 'data.attributes.expiry' is not RFC 3339"
        ) from exc
    if expiry_ts + CLOCK_SKEW_TOLERANCE_SECONDS < now:
        raise LicenseExpired(
            f"the license expired at unix timestamp {expiry_ts}", license=resource, claims=claims
        )


def _enforce_entitlements(resource: LicenseResource, required: Collection[str]) -> None:
    """Require every code in the signed ``entitlements`` list; fail closed when it is absent."""
    granted = resource.attributes.get("entitlements")
    if granted is None:
        raise EntitlementsUnavailable(
            "the license file carries no signed entitlements list (older server?), "
            "so required_entitlements cannot be checked"
        )
    if not isinstance(granted, list):
        raise ValueError("malformed license file: 'data.attributes.entitlements' is not a list")
    missing = [code for code in required if code not in granted]
    if missing:
        raise EntitlementsMissing(missing)
