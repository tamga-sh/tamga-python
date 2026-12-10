"""Offline machine file parsing and verification.

Same inner ``{enc, sig, alg}`` JSON structure as license files, wrapped in
``-----BEGIN/END MACHINE FILE-----`` markers instead. Two key differences
from license checkout (``tamga.checkout.license_file``):

1. The encryption key (when encrypted) needs both the license key and the
   target machine's fingerprint, so a machine file only decrypts on the
   machine it was issued for. Both file types derive their key with
   HKDF-SHA256 (``tamga.crypto.hkdf``); they differ only in salt and
   ``info`` — here the ``info`` is the fingerprint.
2. An **encrypted** machine file's ``enc`` is ``"<nonce_b64>.<cipher_b64>"``:
   two *separately* base64-encoded halves joined by a literal ``.``, not one
   base64 blob of ``nonce ‖ ciphertext ‖ tag``. License files use the single
   blob; machine files do not, so the two decryptors are not interchangeable.
   See the "wire format" note below.

**One signature scheme.** Machine files are signed exactly like licence files:
pure ML-DSA-87 (4627 bytes) with the account's active key, but under their own
context string ``tamga/machine-file/v1``. The context is fixed by the caller's
choice of :class:`MachineFile`, never read from the file: the ``BEGIN`` label is
unsigned, so it is only required to read ``MACHINE FILE``, and a genuine licence
file fails here both on its label and on its signature. ``alg`` is
``base64+ml-dsa-87`` or
``aes-256-gcm+ml-dsa-87``. There is no per-licence signing scheme any
more (the licence's ``scheme`` is ``ML_DSA_87_SIGN`` or null, which means the
same), so the ``scheme`` argument of :meth:`MachineFile.verify` is only checked,
never used to pick a verifier. Every other ``alg`` — the ``ed25519``, ``rsa-*``,
``ecdsa-*`` and ``+v2`` values older servers issued — is refused with no
fallback.

The signed ``iat``/``exp``/``jti``/``kid`` claims are inside the signature, and
:meth:`MachineFile.verify` **enforces** ``exp`` exactly as
``tamga.checkout.license_file`` does — same
``CLOCK_SKEW_TOLERANCE_SECONDS``, same trusted-timestamp escape hatch, and an
expiry surfaces as :class:`MachineFileExpired`, a subclass of
``LicenseFileExpired`` so one ``except`` clause covers both file types.
``exp`` is optional by design: a checkout made without a ``ttl`` produces a
file with no ``exp`` that genuinely never expires, so an absent claim is not
an error.

**Key rotation.** :meth:`MachineFile.verify_with_key_set` is the key-set
counterpart to :meth:`MachineFile.verify`; the file's ``kid`` names the account's
signing key, so a file signed before a rotation still verifies. See
``tamga.checkout.key_set``.

⚠️ **Wire format of an encrypted ``enc``** (server:
``src/shared/crypto/machine_file.rs`` -> ``FieldEncryption::encrypt``): the
nonce and the ciphertext are base64-encoded *independently* and joined with a
``.``; the ciphertext half already carries the appended 16-byte GCM tag. The
signature covers the whole ``enc`` **string**, dot included, so the order is
always: verify the signature, *then* split, *then* decode, *then* decrypt —
never decode attacker-controlled bytes before authenticating them. Which
branch to take is decided by ``alg``'s encoding prefix, never by whether a
``.`` happens to be present.

⚠️ **``alg`` is not covered by the signature** (security-review note, Section
F): the signature covers only ``enc``'s ASCII bytes (see the signing-message
gotcha above) — ``alg`` lives in the same unsigned outer JSON envelope as
``enc``/``sig`` and is never itself authenticated. A party able to tamper
with the unsigned envelope (e.g. a broken transport/storage layer) cannot
forge a new valid certificate this way (they still can't produce a valid
``sig`` over a chosen ``enc``), but *can* turn an otherwise-valid,
correctly-signed certificate into one that fails to decrypt/parse purely by
corrupting ``alg``. ``MachineFile.parse`` therefore validates ``alg``
against the closed ``VALID_ALGORITHMS`` set (mirroring
``tamga.checkout.license_file.LicenseFile``'s check) so a
corrupted value fails fast with a clear ``ValueError`` rather than an opaque
``InvalidTag``/JSON-parse exception from deeper in ``verify()``.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any
from uuid import UUID

from cryptography.exceptions import InvalidSignature, InvalidTag

from tamga.checkout._envelope import b64decode_strict, parse_certificate_envelope
from tamga.checkout.errors import (
    EncryptionRequired,
    ExpiryRequired,
    FingerprintMismatch,
    LicenseMismatch,
    PolicyMismatch,
)
from tamga.checkout.key_set import SigningKeySet, _resolve_signing_key
from tamga.checkout.license_file import (
    LicenseFileClaims,
    LicenseFileExpired,
    _constant_time_equals,
    _enforce_expiry,
    _enforce_not_before,
    _is_uuid_string,
    _parse_claims,
    _reference_time,
    _uuid_of,
)
from tamga.checkout.options import MachineVerifyOptions, normalize_uuids
from tamga.crypto.aes_gcm import decrypt as aes_gcm_decrypt
from tamga.crypto.hkdf import derive_machine_file_key
from tamga.crypto.ml_dsa import MACHINE_FILE_CONTEXT
from tamga.crypto.ml_dsa import verify as ml_dsa_verify
from tamga.errors import SchemeNotSupportedError
from tamga.models.machine import (
    HeartbeatStatus,
    MachineResource,
    parse_fingerprint_strength,
)
from tamga.models.policy import LicenseScheme
from tamga.models.signing_key import SigningKey

PEM_HEADER: str = "-----BEGIN MACHINE FILE-----"
PEM_FOOTER: str = "-----END MACHINE FILE-----"

_NONCE_LENGTH = 12
_GCM_TAG_LENGTH = 16

_ENC_PREFIX_PLAIN = "base64"
_ENC_PREFIX_ENCRYPTED = "aes-256-gcm"
_ENC_SEPARATOR = "."
ALG_PLAIN: str = f"{_ENC_PREFIX_PLAIN}+ml-dsa-87"
ALG_ENCRYPTED: str = f"{_ENC_PREFIX_ENCRYPTED}+ml-dsa-87"

#: The only two `alg` values the server produces for a machine file. Validated
#: against this closed set at parse time (security-review finding M-1: `alg` is not
#: covered by the signature, so a corrupted value must fail fast with a clear error
#: instead of an opaque crypto exception), and never matched by substring.
VALID_ALGORITHMS: frozenset[str] = frozenset({ALG_PLAIN, ALG_ENCRYPTED})


def _require_scheme(scheme: LicenseScheme | None) -> None:
    """Accept only the scheme an ML-DSA-87-signing server can have: ``ML_DSA_87_SIGN`` or null.

    Not a dispatch: there is one verifier. It stays a check because a licence
    that reports any other scheme (an ``ED25519_SIGN`` or ``RSA_2048_*`` licence
    from a server that predates API 0.6.0) was not signed under this SDK's scheme,
    and quietly verifying its file with ML-DSA-87 would hide that.

    Raises:
        tamga.errors.SchemeNotSupportedError: For any other scheme.
    """
    if scheme is None or scheme is LicenseScheme.ML_DSA_87_SIGN:
        return
    raise SchemeNotSupportedError(
        status=422,
        code="SCHEME_NOT_SUPPORTED",
        detail=f"scheme {scheme.value!r} is not supported; only ML_DSA_87_SIGN is",
    )


class MachineFileExpired(LicenseFileExpired):
    """The machine file's signature verified, but its signed ``exp`` has passed.

    Subclasses ``tamga.checkout.license_file.LicenseFileExpired`` on purpose:
    both offline file types carry the same signed ``meta.exp`` claim and a
    caller wants the same reaction to it — "fetch a fresh one", as opposed to
    the "forged or corrupt" reaction an ``InvalidSignature``/``ValueError``
    calls for. A single ``except LicenseFileExpired:`` therefore covers both,
    while the distinct type is still available for callers that want to tell
    which file expired.
    """

    def __init__(self, exp: int, *, claims: LicenseFileClaims | None = None) -> None:
        """Initialize with the signed ``exp`` claim (Unix timestamp) that failed the check."""
        super().__init__(exp, file_kind="machine file", claims=claims)


def _validate_alg(alg: str) -> str:
    """Validate a machine-file ``alg`` and return its encoding prefix.

    Args:
        alg: The raw ``alg`` string from the certificate's outer envelope.

    Returns:
        ``"base64"`` or ``"aes-256-gcm"``.

    Raises:
        ValueError: If ``alg`` is not exactly one of ``VALID_ALGORITHMS``. That
            includes every ``ed25519``, ``rsa-*``, ``ecdsa-*`` and ``+v2``
            value an older server issued: those files stopped verifying with
            API 0.6.0 and have to be checked out again.
    """
    if alg not in VALID_ALGORITHMS:
        raise ValueError(
            f"unsupported machine file algorithm: {alg!r} "
            f"(expected one of {sorted(VALID_ALGORITHMS)}; files issued by a server "
            "older than API 0.6.0 no longer verify and must be checked out again)"
        )
    return alg.partition("+")[0]


@dataclass(frozen=True)
class VerifiedMachineFile:
    """A machine file that verified, and the key it verified under.

    Returned by :meth:`MachineFile.verify_with_key_set`. A dataclass rather than
    a tuple so a later addition here does not break every call site.

    Attributes:
        machine: The verified, embedded machine.
        claims: The signed claims that travelled inside the signature.
        key: The key the signature verified under; ``key.is_retired`` marks a
            file issued before the account's last rotation.
    """

    machine: MachineResource
    claims: LicenseFileClaims
    key: SigningKey

    @property
    def raw_payload(self) -> dict[str, Any]:
        """The verified, decrypted payload exactly as signed (``{"data": ..., "meta": ...}``)."""
        return self.machine.raw if self.machine.raw is not None else {}


@dataclass(frozen=True)
class MachineFile:
    """A parsed (but not yet verified) machine file.

    Attributes:
        enc: The payload string (signing-message gotcha applies here exactly
            as it does for ``LicenseFile`` — see
            ``tamga.checkout.license_file``). Base64 for a plain file;
            ``"<nonce_b64>.<cipher_b64>"`` for an encrypted one.
        sig: The base64-decoded raw signature bytes.
        alg: ``"base64+ml-dsa-87"`` or ``"aes-256-gcm+ml-dsa-87"``.
    """

    enc: str = field(repr=False)
    sig: bytes
    alg: str

    @classmethod
    def parse(cls, certificate: str) -> MachineFile:
        """Parse a machine-file certificate string into its structured form.

        Same PEM-strip / base64-decode / JSON-parse pipeline as
        ``LicenseFile.parse``, with the ``MACHINE FILE`` markers instead of
        ``LICENSE FILE``.

        Args:
            certificate: The full machine-file contents, including PEM markers.

        Returns:
            A parsed, not-yet-verified ``MachineFile``.

        Raises:
            ValueError: On malformed markers, invalid base64/JSON, or an
                ``alg`` value outside ``VALID_ALGORITHMS`` (security-review
                hardening — see module docstring's "``alg`` is not covered
                by the signature" note).
        """
        enc, sig_bytes, alg = parse_certificate_envelope(certificate, PEM_HEADER, PEM_FOOTER)
        _validate_alg(alg)
        return cls(enc=enc, sig=sig_bytes, alg=alg)

    def verify(
        self,
        public_key: bytes,
        scheme: LicenseScheme | None = None,
        license_key: str | None = None,
        fingerprint: str | None = None,
        now: int | None = None,
        *,
        options: MachineVerifyOptions | None = None,
    ) -> MachineResource:
        """Run the full verification pipeline and return the embedded machine.

        Verifies the ML-DSA-87 signature
        (``tamga.crypto.ml_dsa.verify``) over ``enc``'s ASCII bytes with
        ``public_key``. There is one scheme, so ``scheme`` selects nothing: it is
        accepted for call-site compatibility and only checked (``None`` or
        ``ML_DSA_87_SIGN``; anything else raises ``SchemeNotSupportedError``).

        If the file is encrypted, both ``license_key`` and ``fingerprint``
        are required to derive the HKDF-based decryption key.

        The signed ``meta.exp`` claim is enforced once the signature passes —
        that enforcement is not opt-in. An authentic file whose ``exp`` has
        gone by raises :class:`MachineFileExpired` rather than returning a
        resource, so "expired, fetch a fresh one" stays distinguishable from
        "forged or corrupt".

        The signed ``license_id`` and ``policy_id`` are **required**: absent is a
        payload error, never a pass. Machine files issued before the server
        began signing them (2026-09-06) are therefore refused — check out a
        fresh one.

        Args:
            public_key: The account's public key, SubjectPublicKeyInfo DER (the
                decoded 2614 bytes of ``mlDsa87PublicKey`` / ``publicKey``).
            scheme: The license's ``scheme`` from an authenticated response, or
                ``None``. Checked, never used to pick a verifier.
            license_key: Required only if the file is encrypted.
            fingerprint: Required if the file is encrypted. When given for a plain
                file it is compared with the signed ``attributes.fingerprint``
                and a mismatch raises
                :class:`~tamga.checkout.errors.FingerprintMismatch` — a plain
                ``.mach`` otherwise copies to any number of machines.
            now: Current Unix timestamp, used for the ``exp`` check. Defaults
                to the system clock. Pass a server-supplied timestamp instead
                if you are defending against a user winding their clock back
                to revive an expired file — the same escape hatch
                ``LicenseFile.verify`` offers, for the same reason.
            options: Acceptance rules (:class:`~tamga.checkout.options.MachineVerifyOptions`).

        Returns:
            The verified, embedded ``MachineResource``. Note its
            ``heartbeat_status``: unlike the ping/reset/create responses — each
            of which reports a timestamp the same call just wrote — checkout
            resolves the machine by a *read*, so this field is a genuine
            staleness verdict and is the one place in this SDK where
            ``HeartbeatStatus.DEAD`` can actually surface. An unrecognized
            value falls back to ``NOT_STARTED`` rather than raising after the
            signature has already passed.

        Raises:
            tamga.errors.SchemeNotSupportedError: If ``scheme`` is anything but
                ``None`` or ``ML_DSA_87_SIGN``.
            cryptography.exceptions.InvalidSignature: If signature verification fails.
            cryptography.exceptions.InvalidTag: If AES-256-GCM authentication fails.
            MachineFileExpired: If the file is authentic but its signed
                ``exp`` claim has passed (beyond the 60s skew tolerance).
            ValueError: If ``alg`` is not one of ``VALID_ALGORITHMS``, the file
                is encrypted but no ``license_key``/``fingerprint`` was
                supplied, or the payload is malformed / missing its signed
                ``meta`` claims.
        """
        machine, _ = self._verify(public_key, scheme, license_key, fingerprint, now, options)
        return machine

    def verify_with_claims(
        self,
        public_key: bytes,
        scheme: LicenseScheme | None = None,
        license_key: str | None = None,
        fingerprint: str | None = None,
        now: int | None = None,
        *,
        options: MachineVerifyOptions | None = None,
    ) -> tuple[MachineResource, LicenseFileClaims]:
        """As :meth:`verify`, also returning the signed claims.

        Use this when you want ``jti`` for replay detection or ``kid`` for
        key-rotation bookkeeping. Expiry is enforced either way — it is not
        opt-in. The claims are the same ``LicenseFileClaims`` shape the
        ``.lic`` path returns; the server builds both from one struct.

        Args:
            public_key: The account's SPKI DER public key; see :meth:`verify`.
            scheme: The license's ``scheme``, or ``None``; see :meth:`verify`.
            license_key: Required only if the file is encrypted.
            fingerprint: Required only if the file is encrypted.
            now: Current Unix timestamp; see :meth:`verify`.
            options: Acceptance rules; see :meth:`verify`.

        Returns:
            ``(machine, claims)`` — the verified ``MachineResource`` and the
            signed ``iat``/``exp``/``jti``/``kid`` claims that travelled
            inside the signature.
        """
        return self._verify(public_key, scheme, license_key, fingerprint, now, options)

    def verify_with_key_set(
        self,
        key_set: SigningKeySet,
        scheme: LicenseScheme | None = None,
        license_key: str | None = None,
        fingerprint: str | None = None,
        now: int | None = None,
        *,
        options: MachineVerifyOptions | None = None,
    ) -> VerifiedMachineFile:
        """As :meth:`verify_with_claims`, against a key set instead of one key.

        Everything else matches ``LicenseFile.verify_with_key_set`` — see there
        for what a key set is for and where one comes from. The file's ``kid``
        names the account key that signed it, so a file issued before a rotation
        still verifies under the retired key.

        Args:
            key_set: The keys the caller trusts.
            scheme: The license's ``scheme`` from an authenticated response, or
                ``None``; see :meth:`verify`.
            license_key: Required only if the file is encrypted.
            fingerprint: Required only if the file is encrypted.
            now: Current Unix timestamp; see :meth:`verify`.
            options: Acceptance rules; see :meth:`verify`.

        Returns:
            The verified machine, its signed claims, and the key it verified
            under.

        Raises:
            tamga.errors.SchemeNotSupportedError: If ``scheme`` is anything but
                ``None`` or ``ML_DSA_87_SIGN``.
            tamga.checkout.key_set.NoUsableSigningKeyError: If the set holds no
                usable ML-DSA-87 key.
            tamga.checkout.key_set.UnknownSigningKeyError: If the file names a key
                the set does not hold. **Not a forgery** — update the
                application so its compiled-in key set holds the new key (a
                vendor backend may re-fetch; an installed app must not merge
                fetched keys).
            cryptography.exceptions.InvalidSignature: If the key the file names is
                in the set and the signature still fails.
            MachineFileExpired: If the file is authentic but its signed ``exp``
                has passed.
            ValueError: Exactly as :meth:`verify_with_claims`.
        """
        # Reject up front, before touching any parsing or crypto, in the same
        # order `_verify` does.
        _require_scheme(scheme)
        _validate_alg(self.alg)

        # Encode once, and outside the per-key callback: a non-ASCII `enc` must
        # fail identically whatever the set holds, and `_resolve_signing_key`
        # documents its `verify` callback as non-raising.
        message_bytes = self.enc.encode("ascii")
        key, public_key_bytes = _resolve_signing_key(
            key_set,
            lambda public_key: ml_dsa_verify(
                public_key, message_bytes, self.sig, context=MACHINE_FILE_CONTEXT
            ),
            lambda: self._unverified_kid(license_key, fingerprint),
        )
        machine, claims = self._verify(
            public_key_bytes, scheme, license_key, fingerprint, now, options
        )
        return VerifiedMachineFile(machine=machine, claims=claims, key=key)

    def _verify(
        self,
        public_key: bytes,
        scheme: LicenseScheme | None,
        license_key: str | None,
        fingerprint: str | None,
        now: int | None,
        options: MachineVerifyOptions | None = None,
    ) -> tuple[MachineResource, LicenseFileClaims]:
        """Shared verification pipeline behind :meth:`verify`/:meth:`verify_with_claims`."""
        opts = options if options is not None else MachineVerifyOptions()
        reference = _reference_time(now)

        _require_scheme(scheme)

        # Re-validate rather than trusting `parse()` to have run: this
        # dataclass is constructible directly.
        enc_prefix = _validate_alg(self.alg)

        # ⚠️ Same signing-message gotcha as LicenseFile.verify: the ASCII
        # STRING bytes of `enc`, never its decoded bytes. This runs BEFORE
        # any split/decode/decrypt — nothing attacker-controlled is decoded
        # until it has been authenticated.
        message_bytes = self.enc.encode("ascii")
        if not ml_dsa_verify(public_key, message_bytes, self.sig, context=MACHINE_FILE_CONTEXT):
            raise InvalidSignature("machine file signature verification failed")

        if opts.require_encrypted and enc_prefix != _ENC_PREFIX_ENCRYPTED:
            raise EncryptionRequired("a plain machine file was refused: require_encrypted is set")

        plaintext = self._decode_payload(enc_prefix, license_key, fingerprint)

        try:
            parsed = json.loads(plaintext)
        except json.JSONDecodeError as exc:
            raise ValueError("malformed machine file: decrypted payload is not valid JSON") from exc
        try:
            data = parsed["data"]
        except (KeyError, TypeError) as exc:
            raise ValueError("malformed machine file: payload is missing the 'data' key") from exc
        if not isinstance(data, dict):
            raise ValueError("malformed machine file: payload's 'data' is not a JSON object")

        claims = _parse_claims(parsed, file_kind="machine file")
        _enforce_expiry(claims, reference, expired_error=MachineFileExpired)

        if "id" not in data:
            raise ValueError("malformed machine file: payload's 'data' is missing 'id'")
        attributes = data.get("attributes")
        if attributes is None:
            attributes = {}
        if not isinstance(attributes, dict):
            raise ValueError(
                "malformed machine file: payload's 'data.attributes' is not a JSON object"
            )

        # The server signs `license_id` and `policy_id` into every machine file it has issued
        # since 2026-09-06; a file without them cannot be bound to a licence or policy, so
        # absent (or malformed) is a payload error at every entry point, never a pass.
        for key in ("license_id", "policy_id"):
            value = attributes.get(key)
            if not _is_uuid_string(value):
                raise ValueError(
                    f"malformed machine file: payload's 'data.attributes.{key}' is "
                    f"{'missing or ' if value is None else ''}not a UUID"
                )

        # A plain file's payload is readable, so nothing about it proves it was
        # issued for *this* machine: compare the signed fingerprint. (An encrypted
        # file already proved it by decrypting under the fingerprint-derived key;
        # comparing again costs nothing and keeps one rule for both.)
        if fingerprint is not None and not _constant_time_equals(
            str(attributes.get("fingerprint", "")), fingerprint
        ):
            raise FingerprintMismatch(
                "the machine file is bound to a different fingerprint than the one supplied"
            )

        machine = _machine_from(data, attributes, raw=parsed)

        if opts.require_expiry and claims.exp is None:
            raise ExpiryRequired("the machine file carries no signed exp and require_expiry is set")
        _enforce_not_before(claims, reference, file_kind="machine file")

        if opts.expected_license_id is not None:
            expected = _uuid_of(opts.expected_license_id, "expected_license_id")
            if _uuid_of(attributes.get("license_id"), "license_id") != expected:
                raise LicenseMismatch("the machine file belongs to a different license")
        allowed = normalize_uuids(opts.expected_policy_ids)
        if (
            allowed is not None
            and _uuid_of(attributes.get("policy_id"), "policy_id") not in allowed
        ):
            raise PolicyMismatch(
                "the machine file is under a policy that is not in expected_policy_ids"
            )
        return machine, claims

    def _decode_payload(
        self, enc_prefix: str, license_key: str | None, fingerprint: str | None
    ) -> bytes:
        """Decode (and if encrypted, AES-256-GCM-open) an ``enc``.

        Split out of :meth:`_verify` so :meth:`_unverified_kid` runs the exact
        same steps rather than a second, drifting copy. It authenticates nothing
        by itself beyond AES-GCM's tag — the ordering rule is the caller's:
        :meth:`_verify` calls it only after the signature has passed, and
        :meth:`_unverified_kid` only once every key in a set has failed.

        Exact prefix match against the closed ``alg`` vocabulary (security-review
        hardening, finding M-1) — no bare substring check, and never a branch on
        whether a ``.`` happens to appear in ``enc``.
        """
        if enc_prefix == _ENC_PREFIX_ENCRYPTED:
            return self._decrypt(license_key, fingerprint)
        return b64decode_strict(self.enc, "payload", file_kind="machine file")

    def _unverified_kid(self, license_key: str | None, fingerprint: str | None) -> str | None:
        """Read the ``kid`` claim **without** verifying the signature.

        Only ever called by :meth:`verify_with_key_set`, and only once every key
        in the set has failed — see ``tamga.checkout.key_set``'s module docstring
        for why that ordering is the safe one. The value chooses between two
        error labels and is used for nothing else.

        Returns:
            The claimed ``kid``, or ``None`` if the payload cannot be reached or
            carries no readable claims — treated by the caller as an ordinary
            signature failure.
        """
        try:
            enc_prefix = _validate_alg(self.alg)
            plaintext = self._decode_payload(enc_prefix, license_key, fingerprint)
            return _parse_claims(json.loads(plaintext), file_kind="machine file").kid
        # ValueError covers malformed alg/payload and the missing-key paths, plus
        # json.JSONDecodeError (a ValueError subclass); InvalidTag covers a
        # payload that will not decrypt. Not a bare `except`: anything else here
        # is a bug worth surfacing rather than an unreadable `kid`.
        except (ValueError, InvalidTag, RecursionError):
            return None

    def _decrypt(self, license_key: str | None, fingerprint: str | None) -> bytes:
        """Split, decode and AES-256-GCM-open an already-authenticated ``enc``.

        ``enc`` is ``"<nonce_b64>.<cipher_b64>"``: two independently
        base64-encoded halves, with the 16-byte GCM tag already appended to
        the ciphertext half. Decoding the whole string in one pass and
        slicing 12 bytes off the front is the mis-reading this format
        invites — Python's non-validating base64 decoder silently drops the
        ``.`` and yields convincing garbage instead of failing.
        """
        if license_key is None or fingerprint is None:
            raise ValueError(
                "license_key and fingerprint are both required to decrypt an encrypted machine file"
            )
        nonce_b64, separator, cipher_b64 = self.enc.partition(_ENC_SEPARATOR)
        if not separator or _ENC_SEPARATOR in cipher_b64:
            raise ValueError(
                "malformed encrypted machine file payload: expected exactly one "
                f"{_ENC_SEPARATOR!r}-separated '<nonce_b64>.<ciphertext_b64>' pair"
            )
        nonce = b64decode_strict(nonce_b64, "nonce", file_kind="machine file")
        ciphertext_and_tag = b64decode_strict(cipher_b64, "ciphertext", file_kind="machine file")
        if len(nonce) != _NONCE_LENGTH:
            raise ValueError(
                f"malformed encrypted machine file payload: nonce is {len(nonce)} bytes, "
                f"expected {_NONCE_LENGTH}"
            )
        if len(ciphertext_and_tag) < _GCM_TAG_LENGTH:
            raise ValueError(
                "malformed encrypted machine file payload: ciphertext is too short to "
                f"contain a {_GCM_TAG_LENGTH}-byte GCM tag"
            )
        key = derive_machine_file_key(license_key, fingerprint)
        return aes_gcm_decrypt(key, nonce, ciphertext_and_tag)


def _optional_uuid(value: object) -> UUID | None:
    if value is None:
        return None
    return UUID(str(value))


def _machine_from(
    data: dict[str, Any], attributes: dict[str, Any], *, raw: dict[str, Any]
) -> MachineResource:
    """Build the verified ``MachineResource``, keeping every signed id and the raw payload."""
    raw_heartbeat_status = attributes.get("heartbeat_status", "NOT_STARTED")
    try:
        heartbeat_status = HeartbeatStatus(raw_heartbeat_status)
    except ValueError:
        heartbeat_status = HeartbeatStatus.NOT_STARTED

    try:
        fingerprint_strength = parse_fingerprint_strength(attributes.get("fingerprint_strength"))
    except ValueError as exc:
        raise ValueError("malformed machine file: fingerprint_strength is not a string") from exc

    try:
        return MachineResource(
            id=data["id"],
            fingerprint=attributes.get("fingerprint", ""),
            name=attributes.get("name"),
            ip=attributes.get("ip"),
            hostname=attributes.get("hostname"),
            platform=attributes.get("platform"),
            cores=attributes.get("cores"),
            memory=attributes.get("memory"),
            disk=attributes.get("disk"),
            metadata=attributes.get("metadata", {}) or {},
            heartbeat_status=heartbeat_status,
            license_id=_optional_uuid(attributes.get("license_id")),
            policy_id=_optional_uuid(attributes.get("policy_id")),
            owner_id=_optional_uuid(attributes.get("owner_id")),
            group_id=_optional_uuid(attributes.get("group_id")),
            environment_id=_optional_uuid(attributes.get("environment_id")),
            raw=raw,
            fingerprint_scheme=attributes.get("fingerprint_scheme"),
            fingerprint_source=attributes.get("fingerprint_source"),
            fingerprint_strength=fingerprint_strength,
            fingerprint_below_minimum=bool(attributes.get("fingerprint_below_minimum", False)),
        )
    except ValueError as exc:
        raise ValueError("malformed machine file: an id attribute is not a UUID") from exc
