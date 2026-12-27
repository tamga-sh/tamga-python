"""Tamga error hierarchy and JSON:API error envelope parsing.

Every Tamga API error response is a JSON:API error envelope::

    {"errors": [{"id": ..., "status": ..., "code": ..., "title": ...,
                 "detail": ..., "source": {"pointer": ...}}]}

with ``Content-Type: application/vnd.api+json``. HTTP status is fixed per
error variant; ``code`` is the stable, machine-matchable identifier — SDK
code should branch on ``code``, never on ``detail`` (human text, may change
without notice).

Fixed-status codes seen across the SDK surface: ``NOT_FOUND`` (404),
``UNAUTHORIZED`` (401), ``FORBIDDEN`` (403), ``INTERNAL_SERVER_ERROR`` (500,
generic — never leaks DB detail). Per-endpoint conflict/validation codes are
modeled below as typed subclasses.

``429 TOO_MANY_REQUESTS`` is live and modelled as ``RateLimitedError``, which
carries the server's ``Retry-After``. Credential-accepting endpoints run on a
tight per-IP budget that a heartbeat timer reaches easily.

Every error this SDK raises against the server is a ``TamgaError``, so
``except TamgaError:`` is the one handler that catches all of them — including
``MachineOverLimitError``, which additionally inherits ``ValueError`` for
backward compatibility. Note that the *offline* parsers
(``tamga.checkout``, ``tamga.proof``) raise plain ``ValueError``/
``InvalidSignature``/``InvalidTag`` for malformed input; those are local
failures with no server involvement and are deliberately not in this hierarchy.

**Auth is enforced.** ``Authorization: License <key>`` is only accepted when
the license's policy has ``authentication_strategy`` set to ``"LICENSE"`` or
``"MIXED"``. That column defaults to ``"TOKEN"``, and ``"NONE"`` behaves like
``"TOKEN"`` at the auth gate — under either, license-key auth is rejected with
``401 LICENSE_NOT_ALLOWED`` (``LicenseNotAllowedError``). That is a
configuration precondition, **not** a retryable authentication failure: retrying
or re-sending the same key will never succeed. Likewise, a license whose policy
uses ``expiration_strategy: "REVOKE_ACCESS"`` stops authenticating entirely once
it expires (``401 LICENSE_EXPIRED``), while the other three expiration
strategies still authenticate an expired license and report expiry through the
validation ``meta.code`` instead.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any
from uuid import UUID

if TYPE_CHECKING:
    from tamga.models.validation import ValidationCode


class TamgaError(Exception):
    """Base exception for all errors raised by the Tamga SDK.

    Attributes:
        status: HTTP status code of the response that produced this error.
        code: Stable, machine-matchable error code (e.g. ``"NOT_FOUND"``).
        detail: Human-readable detail string. May change without notice —
            never match on this field.
        pointer: JSON:API ``source.pointer`` value, if the server supplied
            one (points at the offending request field).
        meta: The error object's ``meta`` member as the server sent it, or
            ``None`` when absent or not a JSON object. Per-code: today only
            ``FINGERPRINT_TAKEN`` populates it (``machineId``); read that
            through ``FingerprintTakenError.existing_machine_id`` rather than
            by key.
    """

    def __init__(
        self,
        *,
        status: int,
        code: str,
        detail: str,
        pointer: str | None = None,
        meta: dict[str, Any] | None = None,
    ) -> None:
        """Build a ``TamgaError``; see the class docstring for the attribute meanings."""
        self.status = status
        self.code = code
        self.detail = detail
        self.pointer = pointer
        self.meta = meta
        super().__init__(f"{code} ({status}): {detail}")


class RateLimitedError(TamgaError):
    """The server answered ``429 Too Many Requests``.

    Credential-accepting endpoints (session creation, password reset,
    license-key validation, token minting) run on a tight per-IP budget — 5
    requests/second by default — which a heartbeat timer reaches easily.

    Its own class on purpose: a caller that cannot tell "you are going too
    fast, wait N seconds" from "your credential is wrong" will retry the second
    one forever and give up on the first.

    Attributes:
        retry_after: The server's ``Retry-After`` in seconds, when it sent one.
            Wait at least this long before trying again.
    """

    retry_after: int | None = None


class NotFoundError(TamgaError):
    """HTTP 404 — resource not found."""


class UnauthorizedError(TamgaError):
    """HTTP 401 — missing or invalid credentials."""


class ForbiddenError(TamgaError):
    """HTTP 403 — credentials valid but not permitted."""


class InternalServerError(TamgaError):
    """HTTP 500 — generic server error. Never expect leaked DB detail."""


class KeyTakenError(TamgaError):
    """409 ``KEY_TAKEN`` — duplicate license key."""


class FingerprintTakenError(TamgaError):
    """409 ``FINGERPRINT_TAKEN`` — duplicate fingerprint.

    Raised for a duplicate ``(account_id, license_id, fingerprint)`` on
    machine creation, or ``(account_id, machine_id, fingerprint)`` on
    component creation.

    On machine creation the server names the machine already holding the
    fingerprint in ``meta.machineId`` — **only when that machine is on the
    license the create was addressed to**. A conflict from another license
    under ``UNIQUE_PER_POLICY``/``UNIQUE_PER_ACCOUNT`` carries no ``meta``,
    because that machine is not the caller's to adopt.
    ``MachinesClient.activate_machine_idempotent`` reads it to skip the
    paginated search.
    """

    @property
    def existing_machine_id(self) -> UUID | None:
        """The same-license machine already holding the fingerprint, if the server named it.

        Parsed leniently: ``None`` when no ``meta`` was sent (a cross-license
        conflict, or a pre-patch server), when ``machineId`` is absent, or
        when it is not a UUID string.
        """
        raw = (self.meta or {}).get("machineId")
        if not isinstance(raw, str):
            return None
        try:
            return UUID(raw)
        except ValueError:
            return None


class PidTakenError(TamgaError):
    """409 ``PID_TAKEN`` — duplicate PID for a machine's processes."""


class CheckInNotRequiredError(TamgaError):
    """422 ``CHECK_IN_NOT_REQUIRED`` — license's policy has ``require_check_in: false``.

    Surface as a caller error: check ``policy.require_check_in`` before
    scheduling periodic check-ins rather than retrying through this.
    """


class TtlInvalidError(TamgaError):
    """422 ``TTL_INVALID`` — machine checkout ``ttl`` outside ``(0, 31536000]``."""


class PresignTtlInvalidError(TamgaError):
    """422 ``PRESIGN_TTL_INVALID`` — artifact download ``ttl`` outside [60s, 1 week].

    Distinct from ``TtlInvalidError``, which is the *checkout* ``ttl`` and has
    a different range (``(0, 31536000]``). The two codes are separate
    server-side (``artifacts/service.rs:30-38``), and collapsing them would
    report the wrong permitted range to the caller.

    ``ArtifactsClient.get_download_url`` range-checks client-side before
    sending, so reaching this means the bounds drifted server-side.
    """


class StorageUnavailableError(TamgaError):
    """422 ``STORAGE_UNAVAILABLE`` — the server has no object-storage backend configured.

    A deployment-level condition, not a per-caller one: the download handler
    raises it before presigning anything when ``state.storage`` is unset
    (``artifacts/download_artifact.rs:62-68``). Retrying cannot help; the
    server needs configuring.
    """


class ArtifactDownloadError(TamgaError):
    """The presigned storage fetch failed — raised by ``ArtifactsClient.download``.

    Not a Tamga API error: this is the **storage host** answering, so there is
    no JSON:API envelope and no stable ``code`` to dispatch on. ``status`` is
    the storage host's status; ``code`` is a fixed ``"ARTIFACT_DOWNLOAD_FAILED"``.

    Most likely cause is an expired presigned URL — the default lifetime is
    300s server-side — in which case the remedy is to presign again rather
    than to retry the same URL.

    A ``3xx`` also lands here rather than being followed. The SDK's HTTP client
    does not follow redirects, and that is load-bearing on this path: see
    ``ArtifactsClient.download``.
    """


class ArtifactIntegrityError(ArtifactDownloadError):
    """A downloaded artifact does not match what the server published for it.

    Nothing is left behind for a file destination. ``status`` is ``0``: the
    refusal is the SDK's own, not a server response.

    Attributes:
        kind: ``"checksum-mismatch"``, ``"size-mismatch"``,
            ``"checksum-missing"`` or ``"checksum-unsupported"``.
    """

    def __init__(self, *, kind: str, detail: str) -> None:
        """Build the error for one ``kind`` of failure."""
        super().__init__(status=0, code="ARTIFACT_INTEGRITY_FAILED", detail=detail)
        self.kind = kind


class InstallationIdentityError(TamgaError):
    """The installation identity could not be read or saved.

    Attributes:
        kind: ``"corrupt"`` (the stored blob is not one this SDK wrote; it is
            never replaced silently) or ``"storage"`` (``load``/``store`` failed).
        heartbeat: Set when the server answered a heartbeat but the new sequence
            could not be saved: the ``HeartbeatSequence`` it answered with.
    """

    def __init__(self, *, kind: str, detail: str, heartbeat: Any = None) -> None:
        """Build the error for one ``kind`` of failure."""
        super().__init__(status=0, code=f"INSTALLATION_IDENTITY_{kind.upper()}", detail=detail)
        self.kind = kind
        self.heartbeat = heartbeat


class BodyInvalidError(TamgaError):
    """422 ``BODY_INVALID`` — the server rejected the request body.

    ``validate-key`` answers it for an unknown body member, a wrong type, invalid
    JSON or a missing JSON content type. It is a **422**, not a 400: this SDK keys
    on ``code``, never on a hard-coded status, so either status would map here.
    """


class LicenseNotEncryptedError(TamgaError):
    """422 ``LICENSE_NOT_ENCRYPTED`` — ``encrypt=true`` requested but license has no key set."""


class LicenseKeyMissingError(TamgaError):
    """422 ``LICENSE_KEY_MISSING``."""


class SchemeNotSupportedError(TamgaError):
    """422 ``SCHEME_NOT_SUPPORTED`` — a policy ``scheme`` other than ``ML_DSA_87_SIGN``.

    Also raised client-side when an offline verifier is handed a licence whose
    ``scheme`` is anything else, i.e. one issued before API 0.6.0.
    """


class SigningKeyMissingError(TamgaError):
    """422 ``SIGNING_KEY_MISSING`` — the account holds no ML-DSA-87 signing key.

    Also what a signed validation (``TamgaConfig.response_signing``) gets when the
    account has no ML-DSA-87 key: the server never answers unsigned in that case, so
    this surfaces whether or not ``require`` is set — never as a silent downgrade
    to an unsigned verdict.

    Raised by license and machine check-out and by offline-proof generation. The
    server refuses rather than signing with nothing. A server-side condition:
    retrying cannot help, an operator has to give the account a key.
    """


class SecretKeyMissingError(TamgaError):
    """422 ``SECRET_KEY_MISSING`` — token minting refused: the account has no secret key.

    Same remedy class as ``SigningKeyMissingError``: server-side configuration,
    never retryable from the client.
    """


class DatasetInvalidError(TamgaError):
    """422 ``DATASET_INVALID`` — offline proof ``dataset`` payload rejected."""


class MachineLimitExceededError(TamgaError):
    """422 ``MACHINE_LIMIT_EXCEEDED`` — machine creation refused by the policy's machine limit.

    Creation *does* enforce limits: the server runs the check through the
    policy's overage strategy before inserting the row, so under
    ``NO_OVERAGE`` (and any strategy whose multiplied ceiling is already
    reached) ``POST /machines`` fails outright rather than succeeding and
    surfacing the problem at validation time. The equivalent validation code
    is ``ValidationCode.TOO_MANY_MACHINES``.
    """


class CoreLimitExceededError(TamgaError):
    """422 ``CORE_LIMIT_EXCEEDED`` — machine ``cores`` would exceed the policy's core limit.

    Same create-time enforcement as ``MachineLimitExceededError``; the
    equivalent validation code is ``ValidationCode.TOO_MANY_CORES``.
    """


class MemoryLimitExceededError(TamgaError):
    """422 ``MEMORY_LIMIT_EXCEEDED`` — machine ``memory`` would exceed the policy's limit.

    ``memory`` is reported in **megabytes**; reporting bytes inflates the
    license's running total by ~1e6 and trips this on the next activation.
    The equivalent validation code is ``ValidationCode.TOO_MUCH_MEMORY``.
    """


class DiskLimitExceededError(TamgaError):
    """422 ``DISK_LIMIT_EXCEEDED`` — machine ``disk`` would exceed the policy's limit.

    ``disk`` is reported in **megabytes**, same caveat as
    ``MemoryLimitExceededError``. The equivalent validation code is
    ``ValidationCode.TOO_MUCH_DISK``.
    """


class TooManyProcessesError(TamgaError):
    """422 ``TOO_MANY_PROCESSES`` — process spawn refused by the policy's process limit.

    Raised by ``POST /processes``. Note the server never reaps process rows on
    its own, so a crashed process holds its slot until it is deleted
    explicitly.
    """


class MeterLimitExceededError(TamgaError):
    """422 ``METER_LIMIT_EXCEEDED`` — a meter's increment would exceed its ``max_value``.

    Raised by ``EntitlementsClient.increment_entitlement_usage`` when
    ``current_value + increment > max_value``. Replaces the retired global
    ``TOO_MANY_USES`` validation code, which the server no longer emits —
    metering is now per-entitlement rather than a single license-wide
    counter, so the error names *which* entitlement hit its cap.

    Attributes:
        entitlement_id: The entitlement whose ``max_value`` was hit, parsed
            from ``meta.entitlement_id``. ``None`` if the server omitted
            ``meta`` or the field, or it wasn't a UUID string.
    """

    @property
    def entitlement_id(self) -> UUID | None:
        """The entitlement named by ``meta.entitlement_id``, if present and valid."""
        raw = (self.meta or {}).get("entitlement_id")
        if not isinstance(raw, str):
            return None
        try:
            return UUID(raw)
        except ValueError:
            return None


class LicenseSuspendedError(TamgaError):
    """``LICENSE_SUSPENDED`` — the license is suspended.

    Two server paths share the code. ``401`` is the auth gate refusing the
    credential before any endpoint logic runs. ``422`` is a check-out (licence
    file, machine file) or offline-proof request refused for a suspended
    license. Read ``status`` to tell them apart.

    Distinct from the ``ValidationCode.SUSPENDED`` validation result.
    """


class LicenseExpiredError(TamgaError):
    """``LICENSE_EXPIRED`` — expired license under ``expiration_strategy: REVOKE_ACCESS``.

    ``401`` from the auth gate, or ``422`` from a check-out / offline-proof
    request for an expired license. Only ``REVOKE_ACCESS`` refuses outright;
    ``RESTRICT_ACCESS``/``MAINTAIN_ACCESS``/``ALLOW_ACCESS`` still
    authenticate an expired license and report expiry through the validation
    ``meta.code`` instead.
    """


class EncryptionRequiredError(TamgaError):
    """422 ``ENCRYPTION_REQUIRED`` — a plain file was requested but only encrypted ones are issued.

    The server answers it for ``encrypt=false`` when the bearer is a licence
    key, or the policy has ``encrypted = true``. Vendor tokens may still ask
    for plain files unless the policy forbids it.
    """


class ResponseSignatureInvalidError(TamgaError):
    """``RESPONSE_SIGNATURE_INVALID`` — a signed validation response failed verification.

    Raised client-side, never by the server. The response is **not** returned:
    a verdict whose signature does not verify must not be acted on or cached.
    ``status`` is the HTTP status of the response that failed; ``detail`` names
    the step that failed and never echoes the response body.
    """


class ResponseSignatureMissingError(TamgaError):
    """``RESPONSE_SIGNATURE_MISSING`` — signatures are required and the response carried none.

    Raised client-side when ``ResponseSigning.require`` is set and a 2xx reply is
    not a signed ``meta.signed`` envelope. An attacker who can rewrite the body
    would otherwise downgrade every response to unverified.
    """


class ActivationRejected(TamgaError):
    """``activate_machine`` was refused by the post-create validation verdict.

    Raised for any verdict other than ``VALID`` — a suspended or expired
    license, a product or policy scope mismatch, a missing entitlement and so
    on, **except** ``HEARTBEAT_NOT_STARTED``, which keeps the machine (a machine
    created a moment ago cannot have pinged). The machine row that was just
    created is deleted first, so no seat is held. The over-limit verdicts keep
    their dedicated :class:`MachineOverLimitError`. If the delete itself fails
    the error is :class:`ActivationRollbackFailed` instead — a subclass, so one
    ``except ActivationRejected`` still covers every refusal.

    Attributes:
        validation_code: The validation ``meta.code`` that caused the rejection.
        rollback_error: The exception raised while deleting the just-created
            machine, or ``None`` when the rollback succeeded. Set only on
            :class:`ActivationRollbackFailed`.
        machine_id: Id of the machine that was created and should have been
            rolled back.
    """

    def __init__(
        self,
        *,
        status: int,
        code: str,
        detail: str,
        validation_code: ValidationCode,
        rollback_error: BaseException | None = None,
        machine_id: UUID | None = None,
    ) -> None:
        """Build an ``ActivationRejected``; see the class docstring for the attributes."""
        super().__init__(status=status, code=code, detail=detail)
        self.validation_code = validation_code
        self.rollback_error = rollback_error
        self.machine_id = machine_id


class ActivationRollbackFailed(ActivationRejected):
    """``ACTIVATION_ROLLBACK_FAILED`` — the activation was rejected **and** the delete failed.

    The just-created machine **still holds a seat**; ``machine_id`` names it and
    the caller must delete it. The error carries both failures and swallows
    neither: the rejection as ``rejection_code`` / ``rejection_detail`` (and
    ``validation_code``), the delete failure as ``rollback_error`` (also set as
    ``__cause__``). ``code`` is always ``"ACTIVATION_ROLLBACK_FAILED"``.

    Attributes:
        rejection_code: The code that caused the rejection (a validation
            ``meta.code``, or a transport-level code for an untrusted reply).
        rejection_detail: The human-readable rejection.
    """

    def __init__(
        self,
        *,
        status: int,
        rejection_code: str,
        rejection_detail: str,
        validation_code: ValidationCode,
        rollback_error: BaseException,
        machine_id: UUID | None = None,
    ) -> None:
        """Build an ``ActivationRollbackFailed``; see the class docstring."""
        super().__init__(
            status=status,
            code="ACTIVATION_ROLLBACK_FAILED",
            detail=(
                f"{rejection_detail} — ROLLBACK FAILED ({type(rollback_error).__name__}): the "
                f"created machine still holds a seat and must be deleted (machine id {machine_id})"
            ),
            validation_code=validation_code,
            rollback_error=rollback_error,
            machine_id=machine_id,
        )
        self.rejection_code = rejection_code
        self.rejection_detail = rejection_detail


class LicenseNotAllowedError(TamgaError):
    """401 ``LICENSE_NOT_ALLOWED`` — license-key auth is disabled by the policy.

    The policy's ``authentication_strategy`` must be ``"LICENSE"`` or
    ``"MIXED"`` for ``Authorization: License <key>`` to be accepted; it
    defaults to ``"TOKEN"``, and ``"NONE"`` behaves the same way at this gate.
    A configuration precondition, not a transient failure — **do not retry**,
    and do not present it to end users as a bad-key error.
    """


class MachineOverLimitError(TamgaError, ValueError):
    """Machine activation was rejected because the license is at a policy limit.

    Raised by ``tamga.client.MachinesClient.activate_machine`` for both of the
    points at which a limit can stop an activation — the create-time ``422``
    and the validate-time over-limit result — so a caller has one type to
    catch. ``rolled_back`` tells the two apart.

    Note:
        **The ``ValueError`` base is deliberate and must not be removed.**
        Both paths used to raise a bare ``ValueError``; inheriting it keeps
        every existing ``except ValueError:`` handler working, so gaining the
        ``TamgaError`` base is purely additive. Dropping ``ValueError`` later
        would silently break those callers. A regression test asserts the
        ``ValueError`` catch specifically, precisely so this cannot be tidied
        away by accident.

        Being a ``TamgaError`` is the point of the change: this SDK documents
        ``except TamgaError:`` as the way to catch everything it raises against
        the server, and it also raises plain ``ValueError`` all over the
        offline-file parsers for malformed PEM/JSON/certificate input. A bare
        ``ValueError`` therefore filed "the license is at its seat limit" in
        the same bucket as "this file is corrupt" — invisible to the documented
        handler, and catchable by a ``ValueError`` handler written for parsing.

    Attributes:
        validation_code: The ``ValidationCode`` describing the limit that was
            hit — ``TOO_MANY_MACHINES``, ``TOO_MANY_CORES``,
            ``TOO_MUCH_MEMORY``, ``TOO_MUCH_DISK``, or ``TOO_MANY_PROCESSES``.
            On the create-time path the server's ``422`` code is normalized to
            its equivalent here, so this field means the same thing whichever
            path produced the error.
        rolled_back: Whether a machine row had to be deleted. ``False`` on the
            create-time path — the server refused before inserting, so nothing
            existed to remove. ``True`` on the validate-time path — the
            policy's overage strategy let the create through, so the row was
            created and then deleted before raising. Either way no machine
            survives; this says whether a seat was briefly consumed.
        status: HTTP status of the response that produced the rejection:
            ``422`` for the create-time refusal, ``200`` for the validate-time
            one (validation reports an over-limit license inside a *successful*
            response, not an error envelope).
        code: The wire code from that response — a JSON:API error ``code`` such
            as ``MACHINE_LIMIT_EXCEEDED`` on the create-time path, or the
            validation ``meta.code`` on the validate-time path.
    """

    def __init__(
        self,
        *,
        status: int,
        code: str,
        detail: str,
        validation_code: ValidationCode,
        rolled_back: bool,
        pointer: str | None = None,
        meta: dict[str, Any] | None = None,
    ) -> None:
        """Build a ``MachineOverLimitError``; see the class docstring for attribute meanings."""
        super().__init__(status=status, code=code, detail=detail, pointer=pointer, meta=meta)
        self.validation_code = validation_code
        self.rolled_back = rolled_back


class UnknownTamgaError(TamgaError):
    """Fallback for error ``code`` values not yet modeled by this SDK version."""


#: Dispatch table from stable JSON:API ``code`` to the typed exception class.
#: Single lookup point — new codes only need an entry here, not a new
#: call site at every endpoint method (mirrors tamga-rust's
#: ``TamgaError::from_json_api_error`` match statement).
_CODE_TO_EXCEPTION: dict[str, type[TamgaError]] = {
    "NOT_FOUND": NotFoundError,
    "UNAUTHORIZED": UnauthorizedError,
    "FORBIDDEN": ForbiddenError,
    "INTERNAL_SERVER_ERROR": InternalServerError,
    "KEY_TAKEN": KeyTakenError,
    "FINGERPRINT_TAKEN": FingerprintTakenError,
    "PID_TAKEN": PidTakenError,
    "CHECK_IN_NOT_REQUIRED": CheckInNotRequiredError,
    "TTL_INVALID": TtlInvalidError,
    "PRESIGN_TTL_INVALID": PresignTtlInvalidError,
    "STORAGE_UNAVAILABLE": StorageUnavailableError,
    "BODY_INVALID": BodyInvalidError,
    "LICENSE_NOT_ENCRYPTED": LicenseNotEncryptedError,
    "LICENSE_KEY_MISSING": LicenseKeyMissingError,
    "SCHEME_NOT_SUPPORTED": SchemeNotSupportedError,
    "SIGNING_KEY_MISSING": SigningKeyMissingError,
    "SECRET_KEY_MISSING": SecretKeyMissingError,
    "DATASET_INVALID": DatasetInvalidError,
    "MACHINE_LIMIT_EXCEEDED": MachineLimitExceededError,
    "CORE_LIMIT_EXCEEDED": CoreLimitExceededError,
    "MEMORY_LIMIT_EXCEEDED": MemoryLimitExceededError,
    "DISK_LIMIT_EXCEEDED": DiskLimitExceededError,
    "TOO_MANY_PROCESSES": TooManyProcessesError,
    "METER_LIMIT_EXCEEDED": MeterLimitExceededError,
    "LICENSE_SUSPENDED": LicenseSuspendedError,
    "LICENSE_EXPIRED": LicenseExpiredError,
    "LICENSE_NOT_ALLOWED": LicenseNotAllowedError,
    "ENCRYPTION_REQUIRED": EncryptionRequiredError,
}


def parse_error_envelope(status: int, body: bytes, retry_after: int | None = None) -> TamgaError:
    """Parse a JSON:API error envelope and dispatch to a typed ``TamgaError`` subclass.

    Args:
        status: HTTP status code of the response.
        body: Raw response body bytes (JSON:API error envelope).
        retry_after: Parsed ``Retry-After`` header value in seconds, if the
            response carried one (typically only present on a 429).

    Returns:
        The most specific ``TamgaError`` subclass matching the response's
        ``code``, falling back to ``UnknownTamgaError`` for unrecognized codes.
    """
    try:
        parsed = json.loads(body)
        errors = parsed.get("errors") or []
        first = errors[0] if errors else {}
    except (json.JSONDecodeError, AttributeError, IndexError):
        first = {}

    code = first.get("code", "UNKNOWN")
    detail = first.get("detail", "")
    source = first.get("source") or {}
    pointer = source.get("pointer")
    raw_meta = first.get("meta")
    meta = raw_meta if isinstance(raw_meta, dict) else None

    if status == 429:
        err = RateLimitedError(status=status, code=code, detail=detail, pointer=pointer, meta=meta)
        err.retry_after = retry_after
        return err

    exc_cls = _CODE_TO_EXCEPTION.get(code, UnknownTamgaError)
    return exc_cls(status=status, code=code, detail=detail, pointer=pointer, meta=meta)
