"""``TamgaClient`` façade and namespaced sub-clients for every endpoint group.

``TamgaClient`` wraps an ``httpx.Client`` and exposes namespaced sub-clients
(``.licenses``, ``.machines``, ``.components``, ``.processes``,
``.entitlements``, ``.policies``, ``.releases``, ``.artifacts``,
``.accounts``) rather than one flat method namespace, mirroring the server's
own resource grouping.

Redirects: the underlying ``httpx.Client`` is left at httpx's default of
``follow_redirects=False``, and that is load-bearing rather than incidental.
The artifact download route answers ``303`` to a presigned URL on a
third-party storage host, and a followed redirect would carry the request's
``Authorization`` header there. See ``ArtifactsClient.get_download_url``.

Auth note: auth **is** enforced server-side. For the license-key transport
(``Authorization: License <key>``) the license's policy must set
``authentication_strategy`` to ``"LICENSE"`` or ``"MIXED"``; the column
defaults to ``"TOKEN"``, and ``"NONE"`` behaves the same way at the auth gate,
so an unconfigured policy answers ``401 LICENSE_NOT_ALLOWED``
(``tamga.errors.LicenseNotAllowedError``). That is a configuration
precondition, not a transient failure — retrying the same key never helps.

Rate limiting: the server does answer ``429``. Requests that are safe to
repeat are retried here with capped ``Retry-After``/jittered backoff — see
``_is_retryable``, ``_retry_delay``, and ``_request_with_retry`` — and a
request that exhausts ``TamgaConfig.max_retries`` surfaces as
``tamga.errors.RateLimitedError``.
"""

from __future__ import annotations

import builtins
import contextlib
import copy
import hmac
import io
import json
import os
import random
import re
import time
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from typing import Any, BinaryIO, Generic, NoReturn, TypeVar
from uuid import UUID

import httpx

from tamga.artifact_integrity import (
    DownloadedBytes,
    copy_verified,
    expected_digest,
    write_file_verified,
    write_stream_verified,
)
from tamga.checkout.key_set import SigningKeySet
from tamga.errors import (
    ActivationRejected,
    ActivationRollbackFailed,
    ArtifactDownloadError,
    FingerprintTakenError,
    InstallationIdentityError,
    MachineOverLimitError,
    NotFoundError,
    RateLimitedError,
    ResponseSignatureInvalidError,
    TamgaError,
    TtlInvalidError,
    parse_error_envelope,
)
from tamga.fingerprint.hardware import HardwareFingerprint, Source, activation_metadata, detect
from tamga.installation import (
    HeartbeatSequence,
    InstallationFingerprint,
    InstallationIdentity,
    is_sequence_value,
    process_boot_nonce,
)
from tamga.models.artifact import ArtifactResource
from tamga.models.health import HealthStatus
from tamga.models.license import LicenseFileResource, LicenseResource, LicenseScope
from tamga.models.machine import (
    ComponentResource,
    FingerprintStrength,
    HeartbeatStatus,
    MachineFileResource,
    MachineResource,
    ProcessResource,
    parse_fingerprint_strength,
)
from tamga.models.policy import Entitlement, PolicyResource
from tamga.models.release import ReleaseResource
from tamga.models.signing_key import ML_DSA_87_ALGORITHM, SigningKey
from tamga.models.validation import ValidationCode, ValidationMeta, ValidationResult
from tamga.proof import ProofResult
from tamga.response_signing import (
    ResponseSigning,
    accept_header_name,
    accept_header_value,
    is_validation_path,
    verify_response,
)
from tamga.transport import (
    DEFAULT_TIMEOUT_SECONDS,
    AuthTransport,
    BasicAuth,
    LicenseAuth,
    QueryParamAuth,
    apply_auth,
    build_base_url,
    build_root_url,
    parse_response,
    parse_retry_after,
    sanitize_tamga_version,
)

T = TypeVar("T")

#: Recommended machine heartbeat ping interval — roughly 1/3 of the server's
#: *default* 600s heartbeat window. The window is not a constant: it comes from
#: the license's ``policy.heartbeat_duration`` and only falls back to 600s when
#: that column is unset, so a policy with a short window needs a correspondingly
#: shorter interval. Do not compute one by hand — read the policy with
#: ``TamgaClient.licenses.get_policy`` and build the scheduler with
#: ``HeartbeatScheduler.for_policy``, which applies the same 1/3 rule to the
#: window the policy actually sets.
MACHINE_HEARTBEAT_RECOMMENDED_INTERVAL: timedelta = timedelta(seconds=200)

#: Recommended process heartbeat ping interval — well inside the server's
#: hardcoded 30s process heartbeat window, which has no resurrection grace
#: period (see the Tamga API protocol specification section 8).
PROCESS_HEARTBEAT_RECOMMENDED_INTERVAL: timedelta = timedelta(seconds=10)

#: The server's maximum (and this SDK's default) page size for the keyset-
#: paginated list routes. The server clamps `limit` to 1..100 and applies its
#: own default of 25 when the parameter is absent — which is invisible to the
#: caller, so this SDK always sends a page size explicitly.
MAX_PAGE_SIZE: int = 100

#: Server-side bounds on machine/process checkout `ttl` (seconds): must be
#: `> 0` and `<= 31536000` (365 days), else `422 TTL_INVALID`.
MAX_CHECKOUT_TTL_SECONDS: int = 31536000

#: Server-side bounds on the artifact-download presign `ttl` (seconds):
#: `[60, 604800]`, i.e. one minute to one week, else `422 PRESIGN_TTL_INVALID`
#: (`artifacts/service.rs:14-38`).
#:
#: A **different** range from `MAX_CHECKOUT_TTL_SECONDS`, under a different
#: error code — a presigned storage URL and a signed offline licence file are
#: not the same kind of artefact and do not get the same lifetime. Do not
#: collapse the two.
#:
#: Omitting `ttl` does not mean "no expiry": the server defaults to 300s
#: (`PRESIGN_GET_TTL`), well under this minimum, so a URL presigned in advance
#: is likely dead by the time it is used.
MIN_PRESIGN_TTL_SECONDS: int = 60
MAX_PRESIGN_TTL_SECONDS: int = 604800

#: How many pings the SDK aims to fit inside one heartbeat window.
#:
#: Three, so two consecutive pings can be lost — to a `429`, a network blip, a
#: paused process — before the machine falls outside the window. One ping per
#: window would make every single failure terminal.
#:
#: ⚠️ **That promise does not survive `MIN_HEARTBEAT_INTERVAL` on a window
#: shorter than three seconds.** Below that the floor binds and the tolerance
#: degrades: `heartbeat_duration` 3 is where the two constants agree exactly
#: (3s / 3 = 1s), 2 keeps one spare ping, 1 keeps none. Steady state still holds
#: the window in all three, because the server judges liveness on *truncated
#: whole seconds* — see `MIN_HEARTBEAT_INTERVAL`. These two constants interact
#: and neither is reachable from the other, so the whole table is pinned by
#: value in `tests/test_policy_read.py`.
HEARTBEAT_PINGS_PER_WINDOW: int = 3

#: The shortest interval either heartbeat scheduler will actually ping at.
#:
#: A ping loop is throttled by nothing but its own `time.sleep`, and `sleep`
#: honours a sub-second request — which is what makes a sub-second interval
#: dangerous rather than merely odd. Measured on CPython 3.13, a loop doing
#: nothing but sleeping turns at ~1,368,000/sec for `sleep(0)`, ~163,000/sec for
#: `sleep(0.000001)` and ~696/sec for `sleep(0.001)`; the last of those is
#: `sleep` doing as it was asked, to within 1.4x. So a guard aimed only at the
#: values the runtime refuses to honour would catch `timedelta(0)` and pass
#: `timedelta(microseconds=1)` — a *positive* interval issuing 163,000
#: `ping-heartbeat` requests a second, every one individually valid and
#: correctly authenticated, so neither end sees anything obviously wrong. Such a
#: rule describes where a number came from, not what it does. Only a floor
#: bounds the rate.
#:
#: The range is reachable by ordinary mistake rather than only by malice: the
#: schedulers take a `timedelta` while `policy.heartbeat_duration` is a count of
#: **seconds**, so converting by hand in the wrong direction lands squarely in
#: it.
#:
#: One second costs nothing a policy can ask for. `heartbeat_duration` is an
#: integer-**seconds** column, so the shortest window the server can express is
#: 1s, and a once-a-second ping is inside every policy that exists.
#:
#: ⚠️ **It is safe on a 1s window only because the server truncates.**
#: `Machine::heartbeat_status_within` computes
#: `(Utc::now() - hb_ts).num_seconds() <= window_secs`, and chrono's
#: `num_seconds()` returns *whole* seconds, truncating —
#: `Duration::milliseconds(1999).num_seconds() == 1`. A machine therefore first
#: reads `DEAD` at an age of `window_secs + 1` seconds, so every window carries
#: one free second and a 1s window has two seconds of slack at a 1s ping, not
#: zero. Do not restate the rule as "DEAD once the age passes the window": that
#: pessimistic reading makes this floor look broken on short windows when it is
#: not, and it is what a window-aware floor was once proposed to fix. What the
#: floor genuinely costs is `HEARTBEAT_PINGS_PER_WINDOW`'s tolerance, above. The
#: one window the floor cannot hold is `0`, whose entire grace *is* that free
#: second — and this SDK deliberately does not chase it, since the ~333ms ping
#: that would hold it ties the request rate to a truncation artifact rather than
#: a protocol guarantee, for one nonsensical policy value. A negative window is
#: unserveable at any rate.
MIN_HEARTBEAT_INTERVAL: timedelta = timedelta(seconds=1)

#: Hard ceiling on how many pages ``MachinesClient.find_by_fingerprint`` will
#: walk before giving up.
#:
#: The search is bounded three separate ways — this ceiling, the server's own
#: ``meta.page.totalPages``, and an empty page — and the loop is written as a
#: ``range`` so that even a server reporting nonsense page metadata cannot make
#: it spin. That belt-and-braces is deliberate: this SDK has already shipped one
#: list helper that looped forever against an endpoint whose cursor turned out
#: to be inert (see ``EntitlementsClient.list_all``), and the failure mode was an
#: unbounded ``items`` list that exhausted memory rather than an error anyone
#: could see.
MAX_MACHINE_SEARCH_PAGES: int = 20

#: Create-time limit error codes on ``POST /machines``, mapped to the
#: ``ValidationCode`` that describes the same limit.
#:
#: Machine creation is **not** limit-free: the server checks machines/cores/
#: memory/disk before inserting the row. The check runs through the policy's
#: overage strategy, so under a permissive strategy (``ALLOW_ACCESS``-style
#: multipliers, ``ALLOW_1_25X_OVERAGE`` and friends) creation still succeeds and
#: the limit only shows up at validate time — which is why
#: ``MachinesClient.activate_machine`` keeps both paths.
_OVER_LIMIT_CODES: frozenset[ValidationCode] = frozenset(
    {
        ValidationCode.TOO_MANY_MACHINES,
        ValidationCode.TOO_MANY_CORES,
        ValidationCode.TOO_MUCH_MEMORY,
        ValidationCode.TOO_MUCH_DISK,
        ValidationCode.TOO_MANY_PROCESSES,
    }
)

_CREATE_LIMIT_CODE_TO_VALIDATION_CODE: dict[str, ValidationCode] = {
    "MACHINE_LIMIT_EXCEEDED": ValidationCode.TOO_MANY_MACHINES,
    "CORE_LIMIT_EXCEEDED": ValidationCode.TOO_MANY_CORES,
    "MEMORY_LIMIT_EXCEEDED": ValidationCode.TOO_MUCH_MEMORY,
    "DISK_LIMIT_EXCEEDED": ValidationCode.TOO_MUCH_DISK,
}


def _parse_datetime(value: str | None) -> datetime | None:
    """Parse an ISO 8601 timestamp, tolerating a trailing ``Z``.

    ``datetime.fromisoformat`` doesn't accept ``Z`` before Python 3.11 (this SDK supports 3.10).
    """
    if value is None:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _parse_license_resource(
    data: dict[str, Any],
    entitlements_fetcher: Any = None,
) -> LicenseResource:
    return LicenseResource(
        id=UUID(str(data["id"])),
        type=data.get("type", "licenses"),
        attributes=data.get("attributes", {}),
        relationships=data.get("relationships", {}),
        _entitlements_fetcher=entitlements_fetcher,
    )


def _parse_machine_resource(data: dict[str, Any]) -> MachineResource:
    attrs = data.get("attributes", {})
    return MachineResource(
        id=UUID(str(data["id"])),
        fingerprint=attrs.get("fingerprint", ""),
        name=attrs.get("name"),
        ip=attrs.get("ip"),
        hostname=attrs.get("hostname"),
        platform=attrs.get("platform"),
        cores=attrs.get("cores"),
        memory=attrs.get("memory"),
        disk=attrs.get("disk"),
        metadata=attrs.get("metadata") or {},
        heartbeat_status=HeartbeatStatus(attrs.get("heartbeat_status", "NOT_STARTED")),
        last_heartbeat_at=_parse_datetime(attrs.get("last_heartbeat_at")),
        next_heartbeat_at=_parse_datetime(attrs.get("next_heartbeat_at")),
        last_check_out_at=_parse_datetime(attrs.get("last_check_out_at")),
        created=_parse_datetime(attrs.get("created")),
        updated=_parse_datetime(attrs.get("updated")),
        license_id=_optional_uuid(attrs.get("license_id")),
        policy_id=_optional_uuid(attrs.get("policy_id")),
        owner_id=_optional_uuid(attrs.get("owner_id")),
        group_id=_optional_uuid(attrs.get("group_id")),
        environment_id=_optional_uuid(attrs.get("environment_id")),
        fingerprint_scheme=attrs.get("fingerprint_scheme"),
        fingerprint_source=attrs.get("fingerprint_source"),
        fingerprint_strength=parse_fingerprint_strength(attrs.get("fingerprint_strength")),
        fingerprint_below_minimum=bool(attrs.get("fingerprint_below_minimum", False)),
        clone_status=attrs.get("clone_status") or "NONE",
        clone_detected_at=_parse_datetime(attrs.get("clone_detected_at")),
        sequence_duplicate_count=int(attrs.get("sequence_duplicate_count") or 0),
    )


def _optional_uuid(value: object) -> UUID | None:
    return None if value is None else UUID(str(value))


def _fingerprint_strength_csv(strengths: Sequence[FingerprintStrength | str]) -> str:
    if isinstance(strengths, str):
        # A FingerprintStrength is itself a str, so a lone one would be split into letters.
        raise TypeError("fingerprint_strengths takes a sequence of strengths, not a single one")
    wire: list[str] = []
    for strength in strengths:
        text = strength.value if isinstance(strength, FingerprintStrength) else strength
        if not text or "," in text:
            raise ValueError(f"invalid fingerprint strength filter value: {text!r}")
        wire.append(text)
    return ",".join(wire)


def _parse_component_resource(data: dict[str, Any]) -> ComponentResource:
    attrs = data.get("attributes", {})
    return ComponentResource(
        id=UUID(str(data["id"])),
        machine_id=UUID(str(attrs["machine_id"])),
        fingerprint=attrs.get("fingerprint", ""),
        name=attrs.get("name", ""),
        metadata=attrs.get("metadata") or {},
        created=_parse_datetime(attrs.get("created")),
        updated=_parse_datetime(attrs.get("updated")),
    )


def _parse_process_resource(data: dict[str, Any]) -> ProcessResource:
    attrs = data.get("attributes", {})
    return ProcessResource(
        id=UUID(str(data["id"])),
        machine_id=UUID(str(attrs["machine_id"])),
        pid=attrs.get("pid", ""),
        metadata=attrs.get("metadata") or {},
        last_heartbeat_at=_parse_datetime(attrs.get("last_heartbeat_at")),
        created=_parse_datetime(attrs.get("created")),
        updated=_parse_datetime(attrs.get("updated")),
    )


def _parse_entitlement(data: dict[str, Any]) -> Entitlement:
    attrs = data.get("attributes", {})
    return Entitlement(
        id=UUID(str(data["id"])),
        name=attrs.get("name", ""),
        code=attrs.get("code", ""),
        # The server always sends `kind`; the default here is defensive
        # (matching `name`/`code` above) rather than a documented fallback —
        # see `Entitlement.kind`.
        kind=attrs.get("kind", "flag"),
        metadata=attrs.get("metadata") or {},
        created=_parse_datetime(attrs.get("created")),
        updated=_parse_datetime(attrs.get("updated")),
        inherited=attrs.get("inherited"),
        max_value=attrs.get("max_value"),
        current_value=attrs.get("current_value"),
    )


def _parse_policy_resource(data: dict[str, Any]) -> PolicyResource:
    """Parse a JSON:API ``policies`` resource object into a ``PolicyResource``.

    ``PolicyResource.from_api`` takes a flat attributes mapping and looks for
    ``id`` inside it, but JSON:API carries ``id`` on the resource object rather
    than among its attributes — so the id is merged in here. Attributes win on a
    collision: a future server that also emitted an ``id`` attribute would be
    describing the same resource, and preferring the envelope's copy would be an
    arbitrary choice between two spellings of one value.
    """
    attributes = dict(data.get("attributes") or {})
    attributes.setdefault("id", data["id"])
    return PolicyResource.from_api(attributes)


def _parse_release_resource(data: dict[str, Any]) -> ReleaseResource:
    """Parse a JSON:API ``releases`` resource.

    ``releases`` is one of the few resources whose attributes are serialized
    **camelCase**, so the owning product arrives as ``productId`` — not
    ``product_id``, which every other resource this SDK reads would use.

    The casing is per-resource, and reading it off a sibling gets it wrong in
    both directions. ``MachineAttributes``, ``PolicyAttributes``,
    ``LicenseAttributes``, ``ComponentAttributes`` and ``ProcessAttributes`` are
    all snake_case; only ``ReleaseAttributes`` and the two file-checkout
    attribute structs carry ``rename_all = "camelCase"`` — and on those two it
    happens to be invisible, because every one of their fields is a single word.

    **``created`` and ``updated`` are the exception inside the exception.**
    Their struct fields are ``created_at``/``updated_at``, so the camelCase rule
    would make them ``createdAt``/``updatedAt`` — but each carries an explicit
    ``#[serde(rename)]``, and an explicit rename overrides ``rename_all``. They
    really are ``created``/``updated`` on the wire, exactly like every other
    resource. Do not "finish the job" by camelCasing them; that breaks two
    fields that are already right.
    """
    attrs = data.get("attributes", {})
    return ReleaseResource(
        id=UUID(str(data["id"])),
        # camelCase: `product_id` on the struct, `productId` on the wire.
        product_id=UUID(str(attrs["productId"])),
        version=attrs.get("version", ""),
        channel=attrs.get("channel", ""),
        status=attrs.get("status", ""),
        name=attrs.get("name"),
        # Absent rather than null when unset — the server skips serializing it.
        tag=attrs.get("tag"),
        metadata=attrs.get("metadata") or {},
        # Explicit `#[serde(rename)]`, so NOT `createdAt`/`updatedAt`.
        created=_parse_datetime(attrs.get("created")),
        updated=_parse_datetime(attrs.get("updated")),
    )


def _parse_optional_uuid(value: object) -> UUID | None:
    return UUID(str(value)) if value else None


def _parse_artifact_resource(data: dict[str, Any]) -> ArtifactResource:
    """Parse a JSON:API ``artifacts`` resource.

    ``ArtifactAttributes`` (``artifacts/serializer.rs:19-38``) carries
    ``rename_all = "camelCase"``, so the presigned URL arrives as
    ``redirectUrl``. Every other multi-word field on the struct is renamed
    explicitly, which is the trap:

    **``created`` and ``updated`` are NOT ``createdAt``/``updatedAt``.** Their
    struct fields are ``created_at``/``updated_at``, so ``rename_all`` alone
    would camelCase them — but each carries an explicit
    ``#[serde(rename = "created")]`` / ``#[serde(rename = "updated")]``
    (``serializer.rs:34-37``), and an explicit rename wins over ``rename_all``.
    An implementation that applies camelCase uniformly here gets two silently
    null timestamps rather than an error, which is why the fixture this is
    tested against was derived from the Rust struct rather than from these
    field names. Exactly the same exception-inside-the-exception as
    ``_parse_release_resource``.

    ``redirectUrl`` is **absent, not null**, on list and show responses
    (``skip_serializing_if = "Option::is_none"``), so absence is normal and
    must not be treated as a malformed resource.

    Raises:
        ValueError: If ``data`` is not a resource object, or carries no ``id``.
            Guarded rather than subscripted bare: a ``303`` (or any empty-bodied
            2xx) parses to ``None``, and letting that reach ``data["id"]`` or
            ``data.get`` raises ``TypeError``/``AttributeError`` straight past
            this SDK's documented exception contract — the same escape that was
            a HIGH finding on the two ``verify()`` paths.
    """
    if not isinstance(data, dict) or "id" not in data:
        raise ValueError(f"expected a JSON:API artifacts resource object, got {data!r}")
    attrs = data.get("attributes")
    if not isinstance(attrs, dict):
        attrs = {}
    return ArtifactResource(
        id=UUID(str(data["id"])),
        release_id=_parse_optional_uuid(attrs.get("releaseId")),
        filename=attrs.get("filename", ""),
        status=attrs.get("status", ""),
        filetype=attrs.get("filetype"),
        filesize=attrs.get("filesize"),
        checksum=attrs.get("checksum"),
        platform=attrs.get("platform"),
        arch=attrs.get("arch"),
        signature=attrs.get("signature"),
        # camelCase: `redirect_url` on the struct, `redirectUrl` on the wire.
        # Absent (not null) unless this came from the download action.
        redirect_url=attrs.get("redirectUrl"),
        metadata=attrs.get("metadata") or {},
        # Explicit `#[serde(rename)]`, so NOT `createdAt`/`updatedAt`.
        created=_parse_datetime(attrs.get("created")),
        updated=_parse_datetime(attrs.get("updated")),
    )


def _parse_signing_key_resource(data: dict[str, Any]) -> SigningKey:
    """Parse one ``signing-keys`` JSON:API resource.

    Two things here are not guesswork and must not be "tidied":

    - **The resource ``id`` is the ``kid``.** The server sets it from the same
      value it writes into an offline file's signed claim
      (``accounts/serializer.rs:119-123``, whose own comment reads "The ``kid``
      doubles as the resource id — it is what an offline file names"), so a
      fetched key is matched by its ``id`` and needs no local hashing.
      ``SigningKey.computed_kid`` re-derives it purely as a cross-check.
    - **``publicKey`` is camelCase.** ``SigningKeyAttributes``
      (``accounts/serializer.rs:108-117``) is snake_case except for an explicit
      ``#[serde(rename = "publicKey")]`` on that one field. This SDK has already
      shipped the mirror-image bug on ``productId``; the spelling is pinned by
      ``tests/fixtures/signing_keys/list_response.json``, whose keys were derived
      from the Rust struct rather than from these field names.

    Lenient about missing attributes on purpose: this parses the account's whole
    key history, and one unusable row must not strand every file the account has
    already signed. An entry that ends up with no usable key material is simply
    never selected — see ``SigningKeySet.usable_keys``.
    """
    attributes = data.get("attributes") or {}
    # A missing or non-string status stays non-live: only an explicit "active" is.
    status = attributes.get("status")
    return SigningKey(
        kid=str(data["id"]),
        public_key=str(attributes.get("publicKey", "")),
        algorithm=str(attributes.get("algorithm", ML_DSA_87_ALGORITHM)),
        status=status if isinstance(status, str) else "",
        created=_parse_datetime(attributes.get("created")),
        retired=_parse_datetime(attributes.get("retired")),
    )


def _parse_page_meta(meta: dict[str, Any]) -> tuple[int, int, int, int]:
    """Read ``meta.page{number,size,total,totalPages}`` off a list response.

    Note the lone camelCase key in an otherwise snake_case protocol:
    ``totalPages``. Falls back to zeroes rather than raising if the member is
    missing — a page of items with unreadable metadata is still a usable page,
    and ``has_next_page`` then reports ``False``, which stops a pagination loop
    instead of spinning it.
    """
    page = meta.get("page")
    if not isinstance(page, dict):
        return (0, 0, 0, 0)
    return (
        int(page.get("number", 0)),
        int(page.get("size", 0)),
        int(page.get("total", 0)),
        int(page.get("totalPages", 0)),
    )


def _parse_license_file_resource(data: dict[str, Any]) -> LicenseFileResource:
    attrs = data.get("attributes", {})
    return LicenseFileResource(
        certificate=attrs.get("certificate", ""),
        algorithm=attrs.get("algorithm", ""),
        includes=attrs.get("includes", []),
        ttl=attrs.get("ttl"),
        expiry=attrs.get("expiry"),
        issued=attrs.get("issued", ""),
    )


def _parse_validation_meta(meta: dict[str, Any]) -> ValidationMeta:
    return ValidationMeta(
        ts=_parse_datetime(meta.get("ts")) or datetime.now(timezone.utc),
        valid=bool(meta.get("valid", False)),
        detail=meta.get("detail", ""),
        code=ValidationCode(meta.get("code", ValidationCode.UNKNOWN.value)),
    )


def _scope_to_dict(scope: LicenseScope | None) -> dict[str, Any] | None:
    if scope is None:
        return None
    result: dict[str, Any] = {}
    if scope.product is not None:
        result["product"] = str(scope.product)
    if scope.policy is not None:
        result["policy"] = str(scope.policy)
    if scope.user is not None:
        result["user"] = str(scope.user)
    if scope.environment is not None:
        result["environment"] = str(scope.environment)
    if scope.entitlements is not None:
        result["entitlements"] = scope.entitlements
    if scope.fingerprint is not None:
        result["fingerprint"] = scope.fingerprint
    # `version` and `checksum` are deliberately NOT emitted. The server does
    # not ignore them: `reject_unenforced_scope` runs before any validation
    # work and fails the whole call with `422 SCOPE_NOT_SUPPORTED` the moment
    # either key is present, so a caller that sets one gets no `meta.valid` at
    # all. Dropping them here degrades that caller to a working validate
    # instead of a hard failure. The fields stay on `LicenseScope` (removing
    # them would be a breaking change) and are documented as deprecated there.
    return result


@dataclass(frozen=True)
class TamgaConfig:
    """Configuration for a ``TamgaClient``.

    Attributes:
        account_id: Required in both singleplayer and multiplayer server
            modes — in singleplayer mode it must equal the server's
            configured account, or the request resolves as unauthenticated.
        host: API host, without scheme (e.g. ``"api.tamga.sh"``).
        api_version: Sent as the ``Tamga-Version`` request header on every
            request. Should be pinned per SDK major version so server-side
            API evolution doesn't silently change response shapes underneath
            a released SDK version.
        default_auth: The default auth transport used when a per-call auth
            override isn't supplied.
        timeout_seconds: Connect/read timeout for the underlying
            ``httpx.Client``. Defaults to 45s — deliberately longer than the
            server's own 30s request timeout, so a slow request surfaces as
            the server's ``504`` (which carries an ``X-Request-Id`` to quote
            in a support ticket) rather than racing it to a local timeout
            that carries nothing.
        max_retries: How many times a rate-limited (``429``) request is
            retried before giving up. ``0`` disables automatic retries — the
            raised ``RateLimitedError`` still carries ``Retry-After`` so you
            can schedule your own backoff. Only requests that are safe to
            repeat are retried; see ``_is_retryable``.
        user_agent: Optional courtesy ``User-Agent`` header (e.g.
            ``"tamga-python/<version>"``). The server has no requirement or
            handling for this header.
        product_id: Pin this client to one product. When set, validation calls
            (``validate_by_key``, ``validate_by_id``, ``quick_validate``) and
            ``activate_machine`` merge it into ``scope.product``, and every
            reply is checked against it client-side — so even a server that
            silently drops ``scope`` cannot make a licence of another product
            validate. An explicit ``scope.product`` argument wins on conflict.
            One account can run several products on one signing key set, so
            set this.
        response_signing: Ask the validation endpoints to sign their replies
            and verify them against a key set — see
            :mod:`tamga.response_signing`. Set ``require=True``.
    """

    account_id: str
    host: str
    api_version: str = "1"
    default_auth: AuthTransport | None = None
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    user_agent: str | None = None
    max_retries: int = 3
    product_id: UUID | str | None = None
    response_signing: ResponseSigning | None = None
    environment: str | None = None
    """Environment id or code sent as ``Tamga-Environment`` on every API request.

    Environments are an EE server feature: a CE server answers ``402
    EE_REQUIRED`` and an unknown value ``400 ENVIRONMENT_INVALID``. Unset means
    unscoped reads and global writes. A license key inherits its own
    environment without it; a bearer token bound to one does not.
    """


@dataclass(frozen=True)
class Page(Generic[T]):
    """A keyset-paginated page of resources.

    Attributes:
        items: The resources on this page.
        next_after: The cursor to pass as ``after`` to fetch the next page,
            or ``None`` if this is the last page.
    """

    items: list[T]
    next_after: str | None


@dataclass(frozen=True)
class OffsetPage(Generic[T]):
    """An offset-paginated page of resources, with real server-sent page metadata.

    Distinct from ``Page``, and the distinction is not cosmetic. ``Page`` models
    the *keyset* routes, where the server sends no pagination metadata at all
    and the SDK has to synthesize a cursor from ``len(items) == limit``.
    ``GET /machines`` is the one route on this SDK's surface that paginates the
    other way: it answers with ``meta.page{number,size,total,totalPages}``, so
    the page count is known rather than inferred, and pages are addressed by
    number rather than by the previous page's last id.

    Sending ``page[after]`` to an offset route, or a page number to a keyset
    route, is silently ignored in both directions — which is precisely the shape
    of bug that made ``EntitlementsClient.list_all`` loop forever. Keeping the
    two page types apart is what stops a caller writing that loop here.

    Attributes:
        items: The resources on this page.
        page_number: 1-based number of the page returned, as the server floored
            and reports it — not necessarily the number that was requested.
        page_size: Page size the server applied, after clamping to 1..100.
        total: Rows matching the request's filters across every page — not the
            size of the whole table.
        total_pages: Number of pages at this page size. ``0`` when ``total`` is
            ``0``.
    """

    items: list[T]
    page_number: int
    page_size: int
    total: int
    total_pages: int

    @property
    def has_next_page(self) -> bool:
        """Whether a page after this one exists, per the server's own page count."""
        return self.page_number < self.total_pages


def heartbeat_interval_for_policy(policy: PolicyResource) -> timedelta:
    """The machine ping interval this policy implies.

    ``policy.effective_heartbeat_window_seconds / HEARTBEAT_PINGS_PER_WINDOW``,
    which reduces to the 200s default only when the policy leaves
    ``heartbeat_duration`` unset. **This is the supported way to size a
    ``HeartbeatScheduler``** — see ``HeartbeatScheduler.for_policy``, which wires
    it up in one call.

    Read the policy through ``TamgaClient.licenses.get_policy(license_id)``:
    that route authorizes on ``license.read``, which a license-key credential
    holds, whereas ``TamgaClient.policies.get(policy_id)`` authorizes on
    ``policy.read``, which it does not.

    Do **not** try to recover the window from a machine response's
    ``next_heartbeat_at`` instead. The field is computed from whichever window
    the answering query happened to have joined, so ``POST /machines``,
    ``ping-heartbeat``, ``reset-heartbeat`` and ``PATCH /machines/{id}`` all
    size it against the 600s fallback while ``GET /machines/{id}``, the machine
    list, check-out and offline-proof size it against the policy. Two responses
    for the same machine seconds apart can disagree, and nothing on the wire
    says which kind you are holding.

    Args:
        policy: The policy governing the machine's license.

    Returns:
        The ping interval, floor-divided and held at ``MIN_HEARTBEAT_INTERVAL``
        so that an absurdly short policy window cannot turn the scheduler into
        a busy loop. Both schedulers now hold that same floor themselves, so
        this is no longer the only thing standing between a short window and a
        spin — the guarantee holds however the interval was arrived at. See
        ``HEARTBEAT_PINGS_PER_WINDOW`` for what the floor costs once it binds,
        which is loss tolerance rather than liveness, and only below a
        three-second window.
    """
    seconds = policy.effective_heartbeat_window_seconds // HEARTBEAT_PINGS_PER_WINDOW
    return max(MIN_HEARTBEAT_INTERVAL, timedelta(seconds=seconds))


def _send_request(
    http: httpx.Client,
    config: TamgaConfig,
    method: str,
    path: str,
    *,
    json_body: dict[str, Any] | None = None,
    params: dict[str, Any] | None = None,
    auth_override: AuthTransport | None = None,
    is_quick_validate: bool = False,
) -> Any:
    """Shared request-building/sending/parsing helper used by every sub-client.

    Applies the ``Tamga-Version`` header, dispatches ``auth_override`` (or
    ``config.default_auth`` if unset) via ``tamga.transport.apply_auth``, and
    parses the response through ``tamga.transport.parse_response`` (which
    raises a typed ``tamga.errors.TamgaError`` on any non-2xx response).

    Always returns just the parsed ``.data`` payload, already unwrapped from
    the JSON:API envelope. The response ``meta`` object is dropped here, so
    the endpoints that need it (validate, checkout, offline proof) build
    their request through ``_client_request`` and read ``meta`` off the raw
    response via ``_raw_response_meta`` instead.
    """
    return _send_request_raw(
        http,
        config,
        method,
        path,
        json_body=json_body,
        params=params,
        auth_override=auth_override,
        is_quick_validate=is_quick_validate,
    ).data


def _send_raw_response(
    http: httpx.Client,
    config: TamgaConfig,
    method: str,
    path: str,
    *,
    json_body: dict[str, Any] | None = None,
    params: dict[str, Any] | None = None,
    auth_override: AuthTransport | None = None,
    is_quick_validate: bool = False,
) -> httpx.Response:
    """Build, authenticate and send one request, returning the un-parsed response.

    Split out of ``_send_request_raw`` so the endpoints that need the response
    ``meta`` (or, for ``/v1/health``, a body that is not a JSON:API envelope at
    all) can reach the raw response without each rebuilding the header and auth
    assembly and drifting from it.
    """
    headers: dict[str, str] = {
        "Tamga-Version": sanitize_tamga_version(config.api_version),
    }
    if not is_quick_validate:
        headers["Content-Type"] = "application/vnd.api+json"
    if config.user_agent:
        headers["User-Agent"] = config.user_agent

    request_params: dict[str, Any] = dict(params or {})

    auth = auth_override if auth_override is not None else config.default_auth
    if auth is not None:
        apply_auth(headers, request_params, auth)

    return _request_with_retry(
        http,
        config,
        method,
        path,
        json_body=json_body,
        params=request_params,
        headers=headers,
    )


def _send_request_raw(
    http: httpx.Client,
    config: TamgaConfig,
    method: str,
    path: str,
    *,
    json_body: dict[str, Any] | None = None,
    params: dict[str, Any] | None = None,
    auth_override: AuthTransport | None = None,
    is_quick_validate: bool = False,
) -> Any:
    response = _send_raw_response(
        http,
        config,
        method,
        path,
        json_body=json_body,
        params=params,
        auth_override=auth_override,
        is_quick_validate=is_quick_validate,
    )
    return parse_response(response, is_quick_validate=is_quick_validate)


def _send_request_with_meta(
    http: httpx.Client,
    config: TamgaConfig,
    method: str,
    path: str,
    *,
    json_body: dict[str, Any] | None = None,
    params: dict[str, Any] | None = None,
) -> tuple[Any, dict[str, Any]]:
    """Send a request and return ``(data, meta)`` from the JSON:API document.

    ``_send_request`` drops the document's ``meta`` member, which is where the
    offset-paginated routes put ``page{number,size,total,totalPages}``.
    """
    response = _send_raw_response(http, config, method, path, json_body=json_body, params=params)
    parsed = parse_response(response)
    return parsed.data, _raw_response_meta(response)


_RETRYABLE_POST_SUFFIXES = (
    "/actions/validate",
    "/actions/validate-key",
    "/actions/check-in",
    "/actions/check-out",
    "/actions/ping",
    # `/actions/ping-heartbeat` does NOT end with `/actions/ping` — that suffix
    # only matches the process ping route. Leaving it off excluded the single
    # call a machine makes on a timer from backoff, so a throttled heartbeat
    # was dropped silently and the machine drifted toward being culled. Both
    # heartbeat writes are bare idempotent `UPDATE`s server-side, so repeating
    # them is unconditionally safe (unlike `POST /machines`, which burns a seat).
    "/actions/ping-heartbeat",
    "/actions/reset-heartbeat",
)


def _is_retryable(method: str, path: str) -> bool:
    """Is this request safe to repeat after a ``429``?

    ``GET`` always is. Among the ``POST``s only the licensing *actions* are —
    they are effectively idempotent (validate, check in/out, ping or reset a
    heartbeat) and they are precisely the calls a client makes on a timer, so
    they are the ones that hit the rate limit in the first place. The rate
    limiter buckets per ``(caller, route pattern)``, and with proxy headers
    untrusted every caller shares one bucket per route — so a fleet throttles
    itself on exactly these routes.

    Creates are deliberately excluded: retrying ``POST /machines`` risks a
    second activation burning a second seat, and only the caller knows whether
    that is acceptable.
    """
    if method.upper() == "GET":
        return True
    return method.upper() == "POST" and path.endswith(_RETRYABLE_POST_SUFFIXES)


def _retry_delay(attempt: int, retry_after: int | None) -> float:
    """Seconds to wait before retry number ``attempt`` (0-based).

    Prefers the server's ``Retry-After`` — it knows when the bucket refills and
    guessing wastes the budget — but caps it, so a misconfigured or hostile
    proxy cannot park the caller for an hour on one header. Otherwise
    exponential backoff with jitter, because a fleet that all retries on the
    same schedule reconverges into the spike it was backing off from.
    """
    if retry_after is not None:
        return float(max(0, min(retry_after, 60)))
    base = float(2 ** min(attempt, 5))
    return base + random.random()


_URL_QUERY = re.compile(r"\?[^\s'\"<>)]*")


def _credential_strings(
    config: TamgaConfig, headers: dict[str, str], params: dict[str, Any]
) -> set[str]:
    """Every secret this request carries, so a transport error message can be scrubbed of them."""
    secrets_found: set[str] = set()
    auth = config.default_auth
    if isinstance(auth, QueryParamAuth):
        secrets_found.add(auth.value)
    for value in params.values():
        if isinstance(value, str) and len(value) >= 8:
            secrets_found.add(value)
    authorization = headers.get("Authorization")
    if authorization:
        secrets_found.add(authorization)
        secrets_found.add(authorization.split(" ", 1)[-1])
    return {secret for secret in secrets_found if secret}


def _scrub_transport_error(exc: httpx.HTTPError, secrets_found: set[str]) -> httpx.HTTPError:
    """A copy of ``exc`` whose message has no query string and none of the request's secrets.

    Query-param auth puts the credential in the URL, and ``httpx`` transport
    errors may quote the URL. The copy keeps the exception's class, so
    ``except httpx.ConnectError`` handlers keep working, and its ``.request``
    loses its query string. The original is not chained: its message is the
    thing being kept out of logs.
    """
    message = _URL_QUERY.sub("?<redacted>", str(exc))
    for secret in sorted(secrets_found, key=len, reverse=True):
        message = message.replace(secret, "***")
    scrubbed = copy.copy(exc)
    scrubbed.args = (message,)
    request = getattr(exc, "_request", None)
    if request is not None:
        # `_request` backs httpx's read-only `.request` property.
        scrubbed.__dict__["_request"] = httpx.Request(
            request.method, request.url.copy_with(query=None)
        )
    scrubbed.__traceback__ = None
    scrubbed.__cause__ = None
    scrubbed.__context__ = None
    scrubbed.__suppress_context__ = True
    return scrubbed


def _send(
    http: httpx.Client,
    config: TamgaConfig,
    method: str,
    url: str,
    **kwargs: Any,
) -> httpx.Response:
    """``http.request`` with transport errors scrubbed of the credentials in the request."""
    failure: httpx.HTTPError
    try:
        return http.request(method, url, **kwargs)
    except httpx.HTTPError as exc:
        failure = _scrub_transport_error(
            exc,
            _credential_strings(config, kwargs.get("headers") or {}, kwargs.get("params") or {}),
        )
    raise failure


def _encode_json_body(json_body: dict[str, Any] | None) -> bytes | None:
    """Serialise a request body once; the same bytes are hashed (A5) and sent.

    Mirrors ``httpx``'s own ``json=`` encoding (compact separators, no ASCII
    escaping), so a request body is byte-identical to what ``json=`` produced
    before bodies were serialised here.
    """
    if json_body is None:
        return None
    return json.dumps(json_body, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode(
        "utf-8"
    )


def _request_with_retry(
    http: httpx.Client,
    config: TamgaConfig,
    method: str,
    path: str,
    *,
    json_body: dict[str, Any] | None,
    params: dict[str, Any],
    headers: dict[str, str],
    raw_body: bytes | None = None,
) -> httpx.Response:
    """Send a request, transparently retrying while the server answers ``429``.

    Returns the first non-429 response, or the last 429 once the retry budget
    is spent — the caller then turns it into a ``RateLimitedError``.

    This is also the one place signed validation replies are requested and
    verified (``TamgaConfig.response_signing``), so no endpoint method can
    forget to: every validation call funnels through here. The request body is
    serialised once, here, and those exact bytes are both sent and hashed for the
    signature check; bodies are never compressed. ``raw_body`` (bytes already
    encoded, used by the golden-vector tests) takes the place of ``json_body``.
    """
    retryable = _is_retryable(method, path)
    signing = config.response_signing if is_validation_path(path) else None
    body = raw_body if raw_body is not None else _encode_json_body(json_body)
    request_headers = dict(headers)
    # An absolute URL is the server-root health probe, which is outside any environment.
    if config.environment is not None and not path.startswith(("http://", "https://")):
        request_headers["Tamga-Environment"] = config.environment
    has_content_type = any(name.lower() == "content-type" for name in request_headers)
    if body is None:
        # The server's optional-body routes parse whatever claims to be JSON, so a
        # Content-Type on an empty request is a `400` there.
        request_headers = {
            name: value for name, value in request_headers.items() if name.lower() != "content-type"
        }
    elif not has_content_type:
        request_headers["Content-Type"] = "application/json"
    attempt = 0
    while True:
        attempt_headers = request_headers
        nonce = ""
        if signing is not None:
            nonce = signing.next_nonce()
            attempt_headers = {
                **request_headers,
                accept_header_name(): accept_header_value(nonce),
            }
        response = _send(
            http,
            config,
            method,
            path,
            content=body,
            params=params,
            headers=attempt_headers,
        )
        if response.status_code != 429 or not retryable or attempt >= config.max_retries:
            if signing is not None:
                # The verified inner body replaces the envelope, so every caller
                # parses exactly what the signature covered and nothing else.
                return verify_response(response, signing, nonce, body)
            return response
        time.sleep(_retry_delay(attempt, parse_retry_after(response)))
        attempt += 1


def _client_request(
    sub: Any,
    method: str,
    path: str,
    **kwargs: Any,
) -> httpx.Response:
    """Retry-aware ``self._http.request`` for the namespaced sub-clients.

    They build their own requests rather than going through
    ``_send_request_raw`` (they need the raw response for ``meta``), so the
    `429` handling has to be reachable from here too — otherwise the endpoints
    most likely to be throttled, the ones a client calls on a timer, would be
    exactly the ones without backoff.
    """
    params: dict[str, Any] = dict(kwargs.get("params") or {})
    default_auth = sub._config.default_auth
    headers: dict[str, str] = kwargs.get("headers") or {}
    # The sub-clients build their headers without a query string, so query-param
    # auth would silently send no credential at all on these routes.
    if isinstance(default_auth, QueryParamAuth) and "Authorization" not in headers:
        params.setdefault(default_auth.param_name, default_auth.value)
    return _request_with_retry(
        sub._http,
        sub._config,
        method,
        path,
        json_body=kwargs.get("json"),
        params=params,
        headers=headers,
    )


def _raw_response_meta(response: httpx.Response) -> dict[str, Any]:
    """Extract the raw JSON:API ``meta`` object from a response, if present."""
    if not response.content:
        return {}
    body = json.loads(response.content)
    meta = body.get("meta")
    return meta if isinstance(meta, dict) else {}


def _effective_scope(config: TamgaConfig, scope: LicenseScope | None) -> LicenseScope | None:
    """Merge the client-level product pin into a call's scope; an explicit scope wins."""
    if config.product_id is None:
        return scope
    pinned = UUID(str(config.product_id))
    if scope is None:
        return LicenseScope(product=pinned)
    if scope.product is not None:
        return scope
    return replace(scope, product=pinned)


def _same_id(actual: object, expected: UUID) -> bool:
    try:
        return UUID(str(actual)) == expected
    except ValueError:
        return False


def _assert_scope(result: ValidationResult, scope: LicenseScope | None) -> ValidationResult:
    """Client-side scope assertion — always on, fail-closed, defence in depth.

    An old server **silently drops** ``scope`` on ``validate-key``, and any
    intermediary can edit an unsigned reply, so the verdict is not taken on the
    server's word. Under ``scope.product`` (``scope.policy``) a 2xx reply whose
    licence ``product_id`` (``policy_id``) is **absent or differs** is rewritten
    to ``valid=False`` with ``PRODUCT_SCOPE_MISMATCH`` (``POLICY_SCOPE_MISMATCH``)
    whatever the server said. An absent id fails because a reply that does not
    say which product it is for has not shown that it is for yours.

    It cannot run on quick-validate: that reply is flat and carries no licence
    data, so a client with a product pin or any explicit scope must use
    ``validate_by_id``.
    """
    if scope is None:
        return result
    attributes = getattr(result.license, "attributes", None)
    if not isinstance(attributes, dict):
        attributes = {}
    checks = (
        ("product_id", scope.product, ValidationCode.PRODUCT_SCOPE_MISMATCH, "product"),
        ("policy_id", scope.policy, ValidationCode.POLICY_SCOPE_MISMATCH, "policy"),
    )
    for attribute, wanted, code, label in checks:
        if wanted is None:
            continue
        actual = attributes.get(attribute)
        if actual is None or not _same_id(actual, wanted):
            return ValidationResult(
                license=result.license,
                meta=replace(
                    result.meta,
                    valid=False,
                    code=code,
                    detail=(
                        f"the reply does not show a license of the requested {label} "
                        f"({'absent' if actual is None else 'different'} {attribute})"
                    ),
                ),
            )
    return result


def _require_reply_for_key(
    response: httpx.Response, result: ValidationResult, requested_key: str
) -> None:
    """Refuse a signed ``validate-key`` reply that is for a different licence key.

    Defence in depth. The response signature already binds the request body:
    a request with a body is signed in the five-component form, whose
    ``"content-digest";req`` line is the digest of the bytes this SDK sent, so a
    reply signed for another licence key's request fails verification. This
    check additionally refuses a verified reply whose embedded licence
    (``attributes.key``) is not the key that was asked about, in case the
    server ever answers for a different licence than the body named. A reply
    that carries no key is left to the signature.
    """
    attributes = getattr(result.license, "attributes", None)
    echoed = attributes.get("key") if isinstance(attributes, dict) else None
    if echoed is not None and not hmac.compare_digest(
        str(echoed).encode("utf-8"), requested_key.encode("utf-8")
    ):
        raise ResponseSignatureInvalidError(
            status=response.status_code,
            code="RESPONSE_SIGNATURE_INVALID",
            detail="the validation response is for a different licence key than the one requested",
        )


def _license_key_auth(auth: AuthTransport | None) -> bool:
    """Whether ``auth`` is a licence-key credential (not a vendor token)."""
    return isinstance(auth, LicenseAuth) or (
        isinstance(auth, BasicAuth) and auth.license_key is not None
    )


def _default_encrypt(config: TamgaConfig, encrypt: bool | None) -> bool:
    """Resolve a check-out's ``encrypt``: licence-key bearers default to encrypted files.

    The server answers ``422 ENCRYPTION_REQUIRED`` to a licence-key bearer asking
    for a plain file, and a plain file embeds the licence key in readable base64.
    """
    if encrypt is not None:
        return encrypt
    return _license_key_auth(config.default_auth)


@dataclass
class LicensesClient:
    """Namespaced client for ``/licenses`` endpoints. Access via ``TamgaClient.licenses``."""

    _http: httpx.Client
    _config: TamgaConfig
    _entitlements: EntitlementsClient | None = None

    def validate_by_key(self, key: str, *, scope: LicenseScope | None = None) -> ValidationResult:
        """``POST /licenses/actions/validate-key``.

        Sends ``Authorization: License <key>`` using the key being
        validated, unless ``TamgaConfig.default_auth`` was explicitly set to
        something else — auth isn't enforced server-side on this endpoint
        today, but the SDK sends it anyway for forward-compatibility (see
        module docstring).

        ``scope`` is sent as a top-level ``scope`` member beside ``key``
        (``{"key": ..., "scope": {...}}``) and takes the same members as
        :meth:`validate_by_id`; ``version``/``checksum`` are dropped. The
        configured ``TamgaConfig.product_id`` is merged in. An old server drops
        ``scope`` silently, so the reply is also checked client-side and a
        licence of another product comes back ``valid=False`` with
        ``PRODUCT_SCOPE_MISMATCH`` whatever the server said.

        Args:
            key: The licence key.
            scope: What the licence must match.

        Returns:
            The (client-side asserted) validation result.
        """
        auth = self._config.default_auth or LicenseAuth(key)
        effective = _effective_scope(self._config, scope)
        body: dict[str, Any] = {"key": key}
        scope_dict = _scope_to_dict(effective)
        if scope_dict:
            body["scope"] = scope_dict
        response = _client_request(
            self,
            "POST",
            "/licenses/actions/validate-key",
            json=body,
            headers=self._headers(auth_override=auth),
        )
        parsed = parse_response(response)
        meta = _raw_response_meta(response)
        license_data = parsed.data
        result = ValidationResult(
            license=self._license_from_data(license_data) if license_data else None,
            meta=_parse_validation_meta(meta),
        )
        if self._config.response_signing is not None:
            _require_reply_for_key(response, result, key)
        return _assert_scope(result, effective)

    def validate_by_id(
        self,
        license_id: UUID,
        scope: LicenseScope | None = None,
        skip_touch: bool = False,
    ) -> ValidationResult:
        """``POST /licenses/{license_id}/actions/validate``.

        ``skip_touch`` (default ``False``) suppresses the
        ``last_validated_at`` side effect — useful for a client polling
        validity without affecting check-in/telemetry timestamps.
        """
        body: dict[str, Any] = {}
        meta: dict[str, Any] = {}
        scope = _effective_scope(self._config, scope)
        scope_dict = _scope_to_dict(scope)
        if scope_dict:
            meta["scope"] = scope_dict
        if skip_touch:
            meta["skip_touch"] = skip_touch
        if meta:
            body["meta"] = meta

        response = _client_request(
            self,
            "POST",
            f"/licenses/{license_id}/actions/validate",
            json=body if body else None,
            headers=self._headers(),
        )
        parsed = parse_response(response)
        response_meta = _raw_response_meta(response)
        license_data = parsed.data
        return _assert_scope(
            ValidationResult(
                license=self._license_from_data(license_data) if license_data else None,
                meta=_parse_validation_meta(response_meta),
            ),
            scope,
        )

    def quick_validate(self, license_id: UUID) -> ValidationResult:
        """``GET /licenses/{license_id}/actions/validate``.

        Parses the flat plain-JSON response (no ``data`` envelope) via
        ``tamga.transport.parse_response(..., is_quick_validate=True)``.

        Warning:
            The server **skips** the ``last_validated_at`` write whenever the
            request carries an ``Origin`` header, and the response body is
            byte-identical either way — the caller cannot tell. This SDK never
            sends ``Origin``, but a proxy or middleware that injects one turns
            this call into a pure read with no diagnostic. That matters:
            a license with no machines and a null ``last_validated_at`` reports
            ``INACTIVE``, and the same column is the baseline for check-in
            overdue sweeps. When the write must happen, use
            ``validate_by_id`` (``POST``), which has no ``Origin`` branch.

        Warning:
            **Not product-bound.** Quick-validate takes no scope and its reply
            is flat — ``{ts, valid, detail, code}`` with no ``data`` — so neither
            ``scope.product`` nor ``TamgaConfig.product_id`` is sent, and the
            client-side scope assertion cannot run on it: the verdict is the
            server's word for whichever licence the id names, protected only by
            ``response_signing``. A client with a product pin, or any explicit
            scope, must use :meth:`validate_by_id`. This method does not refuse
            the call; it just does not give you the binding.
        """
        data = _send_request(
            self._http,
            self._config,
            "GET",
            f"/licenses/{license_id}/actions/validate",
            is_quick_validate=True,
        )
        return ValidationResult(license=None, meta=_parse_validation_meta(data))

    def get(self, license_id: UUID) -> LicenseResource:
        """``GET /licenses/{license_id}`` — read a license without validating it.

        A pure read: unlike ``validate_by_id`` it touches no timestamp, returns
        no ``meta.valid`` verdict, and tells you nothing about whether the
        license currently passes its policy's checks. Use it to inspect stored
        fields (``status``, ``expiry``, ``machines_count``, ``max_machines``,
        ``metadata``); use ``validate_by_id`` to ask whether the license is
        *valid*.

        Warning:
            **This route is not scoped to the calling credential's own
            license.** The server has a ``require_license_scope`` check that
            confines a license credential to its own license, and applies it to
            exactly five routes — validate, validate-key, quick-validate, and
            both license check-out variants. This is not one of them: it
            authorizes on the ``license.read`` permission and the account
            resolved from the bearer, and nothing further, so a license key that
            authenticates successfully can read every license in the same
            account, including each one's ``attributes.key`` in plain text.
            That is server-side behaviour this SDK cannot fix and does not work
            around; it is documented here so nobody builds a multi-tenant
            assumption on top of it. Reported upstream.

        Args:
            license_id: The license to read.

        Returns:
            The license resource.

        Raises:
            tamga.errors.NotFoundError: If no such license exists in the account.
        """
        data = _send_request(self._http, self._config, "GET", f"/licenses/{license_id}")
        return self._license_from_data(data)

    def get_policy(self, license_id: UUID) -> PolicyResource:
        """``GET /licenses/{license_id}/policy`` — the policy governing this license.

        **This is the SDK's supported way to learn the heartbeat window.**
        ``PolicyResource.effective_heartbeat_window_seconds`` reads
        ``heartbeat_duration`` off the result, and
        ``HeartbeatScheduler.for_policy`` turns it straight into a correctly
        sized ping loop. It is also how to read ``require_check_in`` before
        scheduling check-ins, and ``machine_uniqueness_strategy`` before
        reasoning about a ``409 FINGERPRINT_TAKEN``.

        Prefer this over ``TamgaClient.policies.get``. The two return the same
        resource but authorize differently: this route needs only
        ``license.read``, which a license-key credential holds, while
        ``GET /policies/{policy_id}`` needs ``policy.read``, which it does not —
        so under license-key auth the direct route answers ``403`` and this one
        works.

        Warning:
            Carries the same missing license scoping as ``get``: any license id
            in the account resolves, not just the caller's own.

        Args:
            license_id: The license whose policy to read.

        Returns:
            The policy resource. It carries no ``max_memory``/``max_disk``:
            the server omits both from every policy response even though it
            enforces them, so there was never a value to model.

        Raises:
            tamga.errors.NotFoundError: If the license, or its policy, does not
                exist in the account.
        """
        data = _send_request(self._http, self._config, "GET", f"/licenses/{license_id}/policy")
        return _parse_policy_resource(data)

    def check_in(self, license_id: UUID) -> LicenseResource:
        """``POST /licenses/{license_id}/actions/check-in``, no body.

        Raises:
            tamga.errors.CheckInNotRequiredError: On ``422
                CHECK_IN_NOT_REQUIRED`` — check ``policy.require_check_in``
                before scheduling periodic check-ins rather than retrying
                through this.
        """
        data = _send_request(
            self._http, self._config, "POST", f"/licenses/{license_id}/actions/check-in"
        )
        return self._license_from_data(data)

    def check_out(
        self,
        license_id: UUID,
        encrypt: bool | None = None,
        ttl: int | None = None,
        *,
        as_bytes: bool = False,
    ) -> bytes | LicenseFileResource:
        """``GET``/``POST /licenses/{license_id}/actions/check-out``.

        The ``GET`` variant (``as_bytes=True``) returns the raw ``.lic``
        file contents; the ``POST`` variant (default) returns a structured
        ``LicenseFileResource`` (whose ``.certificate`` field holds the
        identical ``.lic`` content, plus ``ttl``/``expiry``/``issued``
        metadata the raw bytes don't carry). ``id``/certificate content is a
        fresh UUIDv7 per call — **not idempotent**, repeat calls yield
        different certificates.

        The returned certificate is format v2 — verify it with
        ``tamga.checkout.license_file.LicenseFile``, which enforces the
        signed ``exp`` claim.

        ``encrypt=None`` (the default) means encrypted when the configured
        credential is a licence key (``LicenseAuth``, or ``BasicAuth`` with
        ``license_key``) and plain otherwise. The server answers ``422
        ENCRYPTION_REQUIRED`` to a licence-key bearer asking for a plain file,
        and a plain file embeds the licence key in readable base64. ``ttl`` is
        passed through; the server caps ``exp`` at the licence's own expiry and
        applies **no** default ``ttl``, so a perpetual licence checked out
        without one yields a file that never expires.

        Note:
            One method with an ``as_bytes`` switch, rather than the two
            separate methods some sibling SDKs expose, is a deliberate
            choice for this SDK's surface.

        Raises:
            tamga.errors.LicenseNotEncryptedError: On ``422
                LICENSE_NOT_ENCRYPTED`` if ``encrypt=True`` but the license
                has no key set.
            tamga.errors.EncryptionRequiredError: On ``422
                ENCRYPTION_REQUIRED`` if a plain file was asked for where only
                encrypted ones are issued.
            tamga.errors.LicenseSuspendedError: On ``422 LICENSE_SUSPENDED``.
            tamga.errors.LicenseExpiredError: On ``422 LICENSE_EXPIRED`` under
                ``REVOKE_ACCESS``.
        """
        encrypt = _default_encrypt(self._config, encrypt)
        params: dict[str, Any] = {"encrypt": str(encrypt).lower()}
        if ttl is not None:
            params["ttl"] = ttl

        if as_bytes:
            headers = self._headers()
            headers["Accept"] = "application/octet-stream"
            response = _client_request(
                self,
                "GET",
                f"/licenses/{license_id}/actions/check-out",
                params=params,
                headers=headers,
            )
            if response.status_code >= 400:
                raise parse_error_envelope(response.status_code, response.content)
            return response.content

        body = {"meta": {"encrypt": encrypt, "ttl": ttl}}
        data = _send_request(
            self._http,
            self._config,
            "POST",
            f"/licenses/{license_id}/actions/check-out",
            json_body=body,
        )
        return _parse_license_file_resource(data)

    def _headers(self, auth_override: AuthTransport | None = None) -> dict[str, str]:
        headers = {
            "Tamga-Version": sanitize_tamga_version(self._config.api_version),
            "Content-Type": "application/vnd.api+json",
        }
        request_params: dict[str, Any] = {}
        auth = auth_override if auth_override is not None else self._config.default_auth
        if auth is not None:
            apply_auth(headers, request_params, auth)
        if self._config.user_agent:
            headers["User-Agent"] = self._config.user_agent
        return headers

    def _license_from_data(self, data: dict[str, Any]) -> LicenseResource:
        fetcher = None
        if self._entitlements is not None:
            license_id = UUID(str(data["id"]))
            fetcher = lambda: self._entitlements.list_all(license_id)  # noqa: E731
        return _parse_license_resource(data, entitlements_fetcher=fetcher)


def _fingerprint_value(
    fingerprint: str | HardwareFingerprint | InstallationFingerprint,
) -> str:
    if isinstance(fingerprint, str):
        return fingerprint
    return fingerprint.value


def _fingerprint_and_attrs(
    fingerprint: str | HardwareFingerprint | InstallationFingerprint, attrs: dict[str, Any]
) -> tuple[str, dict[str, Any]]:
    """Split a fingerprint argument into the wire string and attrs carrying its metadata.

    Returns new objects; the caller's ``attrs`` and ``metadata`` are not modified.
    """
    metadata = activation_metadata(fingerprint, attrs.get("metadata"))
    value = _fingerprint_value(fingerprint)
    return value, {**attrs, "metadata": metadata}


@dataclass
class MachinesClient:
    """Namespaced client for ``/machines`` endpoints. Access via ``TamgaClient.machines``."""

    _http: httpx.Client
    _config: TamgaConfig

    def create(
        self,
        license_id: UUID,
        fingerprint: str,
        name: str | None = None,
        ip: str | None = None,
        hostname: str | None = None,
        platform: str | None = None,
        cores: int | None = None,
        memory: int | None = None,
        disk: int | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> MachineResource:
        """``POST /machines``.

        Creation **does** enforce the policy's machine/core/memory/disk
        limits, evaluated through its overage strategy: under a strict
        strategy this call fails with a ``422`` before the row exists, while
        under a permissive one it succeeds and the limit only surfaces at
        validation time. Prefer ``activate_machine``, which handles both
        outcomes.

        ``memory`` and ``disk`` are **megabytes**, not bytes. Reporting bytes
        (e.g. ``17179869184`` for 16 GB) inflates the license's running total
        by roughly a million and trips ``MEMORY_LIMIT_EXCEEDED`` /
        ``DISK_LIMIT_EXCEEDED`` on the next activation against the same
        license.

        Note:
            The uniqueness pre-check runs *before* the limit checks, so an
            already-registered fingerprint always yields ``409
            FINGERPRINT_TAKEN`` — never a limit error. How wide "already
            registered" is depends on the policy's machine-uniqueness
            strategy (per license, per policy, or per account).

        Raises:
            tamga.errors.FingerprintTakenError: On ``409 FINGERPRINT_TAKEN``
                for a duplicate fingerprint within the policy's uniqueness
                scope.
            tamga.errors.MachineLimitExceededError: On ``422
                MACHINE_LIMIT_EXCEEDED``.
            tamga.errors.CoreLimitExceededError: On ``422 CORE_LIMIT_EXCEEDED``.
            tamga.errors.MemoryLimitExceededError: On ``422
                MEMORY_LIMIT_EXCEEDED``.
            tamga.errors.DiskLimitExceededError: On ``422 DISK_LIMIT_EXCEEDED``.
        """
        attributes: dict[str, Any] = {"fingerprint": fingerprint}
        if name is not None:
            attributes["name"] = name
        if ip is not None:
            attributes["ip"] = ip
        if hostname is not None:
            attributes["hostname"] = hostname
        if platform is not None:
            attributes["platform"] = platform
        if cores is not None:
            attributes["cores"] = cores
        if memory is not None:
            attributes["memory"] = memory
        if disk is not None:
            attributes["disk"] = disk
        if metadata is not None:
            attributes["metadata"] = metadata

        body = {
            "data": {
                "type": "machines",
                "attributes": attributes,
                "relationships": {"license": {"data": {"type": "licenses", "id": str(license_id)}}},
            }
        }
        data = _send_request(self._http, self._config, "POST", "/machines", json_body=body)
        return _parse_machine_resource(data)

    def delete(self, machine_id: UUID) -> None:
        """Standard resource deletion. Used by ``activate_machine``'s rollback path.

        Made with a licence key (an online deactivation), it counts as a seat transfer and can
        be refused with ``422 TRANSFER_LIMIT_EXCEEDED`` once the policy's
        ``max_transfers_per_year`` is used up. It is raised as a :class:`TamgaError` whose
        ``code`` is that string (never swallowed); a machine created less than 15 minutes ago
        and never used is not charged. A licence-key delete of a machine whose
        ``clone_status`` is ``CONFIRMED`` is refused with ``409 CLONE_STATUS_LOCKED``.
        """
        _send_request(self._http, self._config, "DELETE", f"/machines/{machine_id}")

    def get(self, machine_id: UUID) -> MachineResource:
        """``GET /machines/{machine_id}`` — read a machine without writing to it.

        This is the one plain-JSON route on this SDK's surface that reports a
        machine's **true** heartbeat state. The status is derived from
        ``last_heartbeat_at`` against the policy's window, and this query joins
        the policy, so both ``heartbeat_status`` and ``next_heartbeat_at`` are
        computed against the real window rather than the 600s fallback.

        Contrast the write routes. ``ping_heartbeat`` sets
        ``last_heartbeat_at = NOW()`` and then derives the status from that same
        timestamp, so it can only ever answer ``ALIVE`` or ``RESURRECTED``;
        ``reset_heartbeat`` nulls the column (``NOT_STARTED``); ``create`` never
        sets it (``NOT_STARTED``). A ``DEAD`` reading is therefore reachable
        here and from ``check_out``, and from nowhere else this SDK calls.

        ``DEAD`` still does not mean the row was culled — it means only that the
        last ping is older than the window. Culling is gated on the policy's
        ``require_heartbeat``, which defaults to ``False``, so under a default
        policy the row and its seat survive indefinitely and the next ping
        revives the machine. The only signal that the row is genuinely gone is a
        ``404`` from the ping itself.

        Warning:
            Not scoped to the calling credential's license. No machine route
            applies the server's ``require_license_scope`` check, and a license
            token's default permissions include ``machine.read``, so any machine
            id in the account resolves here.

        Args:
            machine_id: The machine to read.

        Returns:
            The machine resource.

        Raises:
            tamga.errors.NotFoundError: If no such machine exists in the account.
        """
        data = _send_request(self._http, self._config, "GET", f"/machines/{machine_id}")
        return _parse_machine_resource(data)

    def list(
        self,
        *,
        page_number: int = 1,
        page_size: int | None = None,
        search: str | None = None,
        license_id: UUID | None = None,
        platform: str | None = None,
        fingerprint_strengths: Sequence[FingerprintStrength | str] | None = None,
    ) -> OffsetPage[MachineResource]:
        """``GET /machines`` — **offset**-paginated, unlike every other list here.

        This route answers with ``meta.page{number,size,total,totalPages}`` and
        addresses pages by number. It is the only route on this SDK's surface
        that does; ``components``, ``processes`` and ``entitlements`` are keyset
        routes returning ``Page``. Passing ``page[after]`` here is accepted and
        ignored, and so is passing a page number to a keyset route — which is
        exactly why the two return different types rather than one type with
        both sets of fields half-populated.

        There is deliberately no ``list_all`` companion. Walk pages with
        ``OffsetPage.has_next_page`` and a bounded loop; see
        ``find_by_fingerprint`` for the shape.

        Args:
            page_number: 1-based page to fetch. The server floors anything below
                1 and bounds the resulting offset, so a page far past the end
                returns an empty page rather than an error.
            page_size: Rows per page, clamped server-side to 1..100. Defaults to
                the maximum. The server's own default of 25 is applied silently
                when the parameter is absent, so the SDK always sends one — but
                note the reason differs from the keyset routes: here ``total``
                makes truncation visible either way, so this is about
                predictability rather than about detecting a short page.
            search: Free-text term, sent as ``filter[q]``. **A case-insensitive
                substring match across ``name``, ``hostname`` *and*
                ``fingerprint``**, not an exact match on any of them, and the
                term is truncated to 200 characters server-side. Treat the
                result as a superset to filter locally — see
                ``find_by_fingerprint``.
            license_id: Restrict to machines on one license, sent as
                ``filter[license]``. ``MachineResource.license_id`` is filled
                when the server sends it, but this SDK does not rely on that
                (an older server may omit it), so this filter stays the way to
                tie a listed machine to a license.
            platform: Restrict to one platform string, sent as
                ``filter[platform]``.
            fingerprint_strengths: Keep only machines whose fingerprint the server rates as
                one of these, sent as **one** comma-separated
                ``filter[fingerprint_strength]``; ``None`` or an empty sequence sends no
                parameter. To find the weak machines, ask for ``HARDWARE_WEAK``,
                ``OS_INSTALL``, ``CUSTOM`` and ``UNREPORTED`` rather than reading
                ``MachineResource.fingerprint_below_minimum`` off every page: that flag
                follows each machine's policy, this filter does not. Members of
                ``FingerprintStrength`` or their raw wire strings.

        Returns:
            One page of machines plus the server's own page metadata.

        Raises:
            TypeError: If ``fingerprint_strengths`` is a single string instead of a sequence.
            ValueError: If a strength is empty or contains a comma, which would corrupt
                the comma-separated value.
        """
        effective_size = page_size if page_size is not None else MAX_PAGE_SIZE
        params: dict[str, Any] = {
            "page[number]": page_number,
            "page[size]": effective_size,
        }
        if search is not None:
            params["filter[q]"] = search
        if license_id is not None:
            params["filter[license]"] = str(license_id)
        if platform is not None:
            params["filter[platform]"] = platform
        if fingerprint_strengths:
            params["filter[fingerprint_strength]"] = _fingerprint_strength_csv(
                fingerprint_strengths
            )

        data, meta = _send_request_with_meta(
            self._http, self._config, "GET", "/machines", params=params
        )
        number, size, total, total_pages = _parse_page_meta(meta)
        return OffsetPage(
            items=[_parse_machine_resource(d) for d in (data or [])],
            page_number=number,
            page_size=size,
            total=total,
            total_pages=total_pages,
        )

    def update(
        self,
        machine_id: UUID,
        *,
        name: str | None = None,
        ip: str | None = None,
        hostname: str | None = None,
        platform: str | None = None,
        cores: int | None = None,
        memory: int | None = None,
        disk: int | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> MachineResource:
        """``PATCH /machines/{machine_id}`` — update mutable machine attributes.

        Every field is optional and **omitted fields are left untouched**: the
        server applies each one through ``COALESCE(new, existing)``. The
        corollary is that ``None`` means "leave alone", not "clear" — there is
        no way through this route to null out a column that already has a value.

        ``fingerprint`` is not updatable, by design: it is the identity the
        uniqueness scope and every activation check are keyed on.

        ``memory`` and ``disk`` are **megabytes**, the same unit as ``create``,
        and they feed the same license-wide totals that create-time and
        validate-time limit checks compare against.

        Warning:
            Not scoped to the calling credential's license, and this one
            **writes**. No machine route applies the server's
            ``require_license_scope`` check, and a license token's default
            permissions include ``machine.update``, so a license key can patch
            any machine in the account — not only the ones on its own license.
            Reported upstream.

        Note:
            The response's ``heartbeat_status`` and ``next_heartbeat_at`` are
            computed against the **600s fallback**, not the policy's window:
            this route's ``UPDATE ... RETURNING`` does not join ``policies``.
            The status can still read ``DEAD`` here (unlike on a ping, since
            this write does not touch ``last_heartbeat_at``) — but judged
            against the wrong window whenever the policy sets a different one.
            Read the machine back with ``get`` if either field matters.

        Args:
            machine_id: The machine to update.
            name: New display name.
            ip: New IP address.
            hostname: New hostname.
            platform: New platform string.
            cores: New core count.
            memory: New memory, in **megabytes**.
            disk: New disk, in **megabytes**.
            metadata: Replacement metadata object. Replaces the stored object
                wholesale rather than merging into it.

        Returns:
            The updated machine resource.

        Raises:
            tamga.errors.NotFoundError: If no such machine exists in the account.
            tamga.errors.ForbiddenError: If the credential's role may not update
                machines.
        """
        attributes: dict[str, Any] = {}
        if name is not None:
            attributes["name"] = name
        if ip is not None:
            attributes["ip"] = ip
        if hostname is not None:
            attributes["hostname"] = hostname
        if platform is not None:
            attributes["platform"] = platform
        if cores is not None:
            attributes["cores"] = cores
        if memory is not None:
            attributes["memory"] = memory
        if disk is not None:
            attributes["disk"] = disk
        if metadata is not None:
            attributes["metadata"] = metadata

        body = {"data": {"type": "machines", "attributes": attributes}}
        data = _send_request(
            self._http, self._config, "PATCH", f"/machines/{machine_id}", json_body=body
        )
        return _parse_machine_resource(data)

    def activate_machine(
        self,
        license_id: UUID,
        fingerprint: str | HardwareFingerprint | InstallationFingerprint,
        *,
        scope: LicenseScope | None = None,
        **attrs: Any,
    ) -> MachineResource:
        """Create a machine, then validate the license, rolling back on **any** bad verdict.

        A seat is only kept when the post-create validation says ``VALID``.
        Every other verdict — suspended, expired, a product or policy scope
        mismatch, a missing entitlement, a limit — deletes the machine that was
        just created before the error is raised, so a refused activation never
        holds a seat. (It used to roll back on the five over-limit codes only and
        hand back a live machine for a suspended or wrong-product licence.)

        A limit can also stop the activation earlier, at creation:

        1. **At creation.** The server checks machines/cores/memory/disk
           before inserting the row and answers ``422``
           ``MACHINE_LIMIT_EXCEEDED`` / ``CORE_LIMIT_EXCEEDED`` /
           ``MEMORY_LIMIT_EXCEEDED`` / ``DISK_LIMIT_EXCEEDED``. No row was
           created, so there is nothing to roll back — this method normalizes
           the code to its ``ValidationCode`` equivalent
           (``TOO_MANY_MACHINES`` / ``TOO_MANY_CORES`` / ``TOO_MUCH_MEMORY`` /
           ``TOO_MUCH_DISK``) and raises
           ``tamga.errors.MachineOverLimitError`` with ``rolled_back=False``,
           without issuing a ``DELETE``.
        2. **At validation.** The create-time check runs through the policy's
           overage strategy, so under a permissive strategy creation succeeds
           and the same limit only surfaces in the validate response's
           ``meta.code``. The just-created machine is deleted before raising
           ``MachineOverLimitError`` with ``rolled_back=True``.

        **A failed rollback is never swallowed.** If the ``DELETE`` itself fails,
        ``tamga.errors.ActivationRejected`` is raised with the rejecting verdict
        in ``validation_code`` and the delete failure in ``rollback_error``; the
        machine then still holds a seat and ``machine_id`` says which. A network
        error (or a 5xx / rate-limit answer) while *validating* is not a verdict: it
        propagates and the machine is left alone — it still holds a seat, and
        ``activate_machine_idempotent`` recovers it on the retry. A reply that
        cannot be trusted (bad or missing signature, a 4xx refusal, a malformed
        body) rolls the machine back and raises ``ActivationRejected`` naming it.

        The validation runs with ``scope`` merged with ``TamgaConfig.product_id``
        (an explicit ``scope.product`` wins) and is asserted client-side.

        Args:
            license_id: The license to activate the machine against.
            fingerprint: The machine's unique fingerprint: a string (a custom
                fingerprint, e.g. from ``machine_fingerprint``) or the
                ``HardwareFingerprint`` that ``tamga.fingerprint.detect`` /
                ``TamgaClient.detect_fingerprint`` returned. Either way the SDK
                writes ``metadata.fingerprint`` (``{"scheme": "custom"}`` for a
                string; scheme, source and strength for a detected one) next
                to your own ``metadata`` keys.
            scope: What the licence must match for the activation to stand.
                Pass ``LicenseScope(entitlements=[...])`` to require entitlements.
                Under ``require_heartbeat`` a fingerprint scope answers
                ``HEARTBEAT_NOT_STARTED`` for a machine that has not pinged yet;
                that verdict does **not** roll the machine back (every other
                non-``VALID`` one does) and the call returns the machine — start
                its heartbeat.
            **attrs: Additional optional machine attributes (``name``,
                ``ip``, ``hostname``, ``platform``, ``cores``, ``memory``,
                ``disk``, ``metadata``). ``memory``/``disk`` are in
                **megabytes** — see ``create``. The ``metadata`` key
                ``fingerprint`` is reserved for the SDK.

        Returns:
            The created (and license-validated) ``MachineResource``.

        Raises:
            tamga.fingerprint.ReservedMetadataKeyError: If your ``metadata``
                already holds the reserved ``fingerprint`` key. A ``ValueError``;
                raised before any request is made.
            tamga.errors.MachineOverLimitError: If either limit path above
                rejects the activation and the rollback (where one was needed)
                succeeded. Read ``validation_code`` for which limit was hit and
                ``rolled_back`` for which path produced it. It subclasses both
                ``TamgaError`` and ``ValueError``.
            tamga.errors.ActivationRejected: For any other non-``VALID``
                verdict, or whenever the rollback failed.
            tamga.errors.FingerprintTakenError: If the fingerprint is already
                registered within the policy's uniqueness scope. This method
                does not recover from that; ``activate_machine_idempotent``
                does, by looking the existing machine back up.
        """
        fingerprint_value, attrs = _fingerprint_and_attrs(fingerprint, attrs)
        try:
            machine = self.create(license_id, fingerprint_value, **attrs)
        except TamgaError as exc:
            equivalent = _CREATE_LIMIT_CODE_TO_VALIDATION_CODE.get(exc.code)
            if equivalent is None:
                raise
            # Creation was refused, so no row exists: rolling back here would
            # DELETE a machine id we never received (or, worse, someone
            # else's). Raise the same type as the validate-time path so
            # callers keep one branch for "over limit"; `rolled_back` tells
            # the two apart.
            raise MachineOverLimitError(
                status=exc.status,
                code=exc.code,
                detail=(
                    f"machine activation rejected: creation returned {exc.code} "
                    f"({equivalent.value}) — no machine was created, nothing to roll back"
                ),
                validation_code=equivalent,
                rolled_back=False,
                pointer=exc.pointer,
                meta=exc.meta,
            ) from exc

        licenses = LicensesClient(_http=self._http, _config=self._config)
        try:
            result = licenses.validate_by_id(license_id, scope)
        except httpx.HTTPError:
            raise  # no verdict, and no way to know one: surfaced, machine left for a retry
        except RateLimitedError:
            raise
        except TamgaError as exc:
            if exc.status >= 500:
                raise
            # A reply we cannot trust (bad/missing signature) or a refusal we cannot read:
            # fail closed, and say which machine was created.
            self._roll_back_untrusted_activation(machine.id, exc)
        except (ValueError, KeyError, TypeError) as exc:
            self._roll_back_untrusted_activation(machine.id, exc)

        verdict = result.meta.code
        if verdict is ValidationCode.VALID and result.meta.valid:
            return machine
        if verdict is ValidationCode.HEARTBEAT_NOT_STARTED:
            # A machine created a moment ago cannot have pinged yet, so a policy that
            # requires heartbeats reports this on every fresh activation. Rolling back
            # would make every such activation fail: keep the machine, the app starts
            # the heartbeat.
            return machine

        over_limit = verdict in _OVER_LIMIT_CODES
        # `status=200`: validation reports its verdict inside a *successful*
        # response, not an error envelope, so there is no error status to carry.
        # `code` is that response's `meta.code`.
        rollback_error: Exception | None = None
        try:
            self.delete(machine.id)
        except Exception as exc:  # recorded on the raised error, never dropped
            rollback_error = exc

        if over_limit and rollback_error is None:
            raise MachineOverLimitError(
                status=200,
                code=verdict.value,
                detail=(
                    f"machine activation rejected: license validation returned "
                    f"{verdict.value} — the created machine has been rolled back"
                ),
                validation_code=verdict,
                rolled_back=True,
            )
        rejection = (
            f"machine activation rejected: license validation returned {verdict.value} "
            f"({result.meta.detail})"
        )
        if rollback_error is not None:
            raise ActivationRollbackFailed(
                status=200,
                rejection_code=verdict.value,
                rejection_detail=rejection,
                validation_code=verdict,
                rollback_error=rollback_error,
                machine_id=machine.id,
            ) from rollback_error
        raise ActivationRejected(
            status=200,
            code=verdict.value,
            detail=rejection + " — the created machine has been rolled back",
            validation_code=verdict,
            machine_id=machine.id,
        )

    def _roll_back_untrusted_activation(self, machine_id: UUID, cause: BaseException) -> NoReturn:
        """Delete a just-created machine whose validation reply could not be trusted, then raise.

        Not a verdict, so there is no ``ValidationCode`` to report — ``UNKNOWN`` stands
        in. The point is that the created machine never silently keeps a seat, and that
        the error names it (``machine_id``) and any failure to delete it.
        """
        rollback_error: Exception | None = None
        try:
            self.delete(machine_id)
        except Exception as exc:  # recorded on the raised error, never dropped
            rollback_error = exc
        code = str(getattr(cause, "code", None) or type(cause).__name__)
        status = int(getattr(cause, "status", 0))
        rejection = (
            "machine activation rejected: the license validation reply could not be "
            f"trusted ({type(cause).__name__})"
        )
        if rollback_error is not None:
            raise ActivationRollbackFailed(
                status=status,
                rejection_code=code,
                rejection_detail=rejection,
                validation_code=ValidationCode.UNKNOWN,
                rollback_error=rollback_error,
                machine_id=machine_id,
            ) from rollback_error
        raise ActivationRejected(
            status=status,
            code=code,
            detail=rejection + " — the created machine has been rolled back",
            validation_code=ValidationCode.UNKNOWN,
            machine_id=machine_id,
        ) from cause

    def find_by_fingerprint(
        self,
        fingerprint: str,
        *,
        license_id: UUID,
        max_pages: int = MAX_MACHINE_SEARCH_PAGES,
    ) -> MachineResource | None:
        """Find a machine already registered to ``license_id`` by exact fingerprint.

        There is **no exact fingerprint filter server-side.** The nearest thing
        is the free-text ``filter[q]`` term, which is a case-insensitive
        substring match over ``name``, ``hostname`` and ``fingerprint``, and
        which the server truncates to 200 characters. So this method uses the
        search only to narrow the candidate set and then compares
        ``machine.fingerprint`` exactly in Python. Both approximations run in
        the safe direction — a truncated term matches a *superset*, and a
        substring hit is discarded unless it is also an exact match — so the
        result is never a machine with a different fingerprint.

        The scan is bounded three independent ways: by ``max_pages``, by the
        server's own ``meta.page.totalPages``, and by an empty page. The loop is
        a ``range`` rather than a ``while``, so even page metadata that never
        terminates cannot make it spin. That is deliberate belt-and-braces: this
        SDK previously shipped a list helper that looped forever against a route
        whose cursor turned out to be inert, growing its result list until the
        process ran out of memory.

        **``license_id`` is required, and that is a correctness constraint rather
        than caution.** ``MachineResource.license_id`` is populated only when the
        server sends it, and nothing here may depend on that, so the thing tying
        a listed machine to a license is this filter — an unscoped search returns
        rows the caller cannot reliably attribute and must not act on. See
        ``activate_machine_idempotent`` for why handing one back would be
        actively wrong. A deliberate account-wide search is still possible
        through ``list(search=...)``, where it is explicit.

        Scoping costs nothing in recall for the case this exists to serve. All
        three machine-uniqueness strategies include the caller's own license in
        their duplicate check — ``UNIQUE_PER_LICENSE`` matches it exactly,
        ``UNIQUE_PER_POLICY`` joins on the policy that license already belongs
        to, and ``UNIQUE_PER_ACCOUNT`` covers everything — so a genuine
        re-activation of the same license and fingerprint is found here under
        every strategy.

        Args:
            fingerprint: The exact fingerprint to find. Must not be blank —
                a blank term is *ignored* by the server rather than matching
                nothing, which would widen the search rather than narrow it.
            license_id: The license to search within, sent as
                ``filter[license]``. Required; see above.
            max_pages: Hard ceiling on pages walked. Each page holds up to 100
                machines.

        Returns:
            The matching machine, or ``None`` if the scan completed without an
            exact match on this license.

        Raises:
            ValueError: If ``fingerprint`` is empty or whitespace-only.
        """
        if not fingerprint.strip():
            raise ValueError(
                "fingerprint must be a non-empty string — the server ignores a blank "
                "search term, which would widen this search to the whole license "
                "instead of matching none"
            )
        for page_number in range(1, max_pages + 1):
            page = self.list(
                page_number=page_number,
                page_size=MAX_PAGE_SIZE,
                search=fingerprint,
                license_id=license_id,
            )
            for machine in page.items:
                if machine.fingerprint == fingerprint:
                    return machine
            if not page.items or not page.has_next_page:
                return None
        return None

    def activate_machine_idempotent(
        self,
        license_id: UUID,
        fingerprint: str | HardwareFingerprint | InstallationFingerprint,
        *,
        scope: LicenseScope | None = None,
        **attrs: Any,
    ) -> MachineResource:
        """``activate_machine``, but a re-activation returns the existing machine.

        The server reports a repeat activation as ``409 FINGERPRINT_TAKEN``
        rather than returning the row, and that is intentional on its side: its
        own comment reads "already activated, carry on". Getting from there back
        to the machine's id needs a second lookup, which is what this adds.

        1. Try ``activate_machine`` — create, validate, roll back on an
           over-limit verdict. Anything it returns or raises other than
           ``FingerprintTakenError`` passes straight through, including
           ``MachineOverLimitError``.
        2. On ``FingerprintTakenError``, adopt the machine ``meta.machineId``
           names with one ``get`` — the server sends it only for a conflict on
           this license — and otherwise look the machine up by exact
           fingerprint **within this license**.
        3. If the lookup finds nothing, re-raise the conflict — with the
           original chained onto it — because there is nothing truthful to
           return.

        **Step 3 is the interesting one, and the scoping in step 2 is
        deliberate.** A machine on this license with this fingerprint trips the
        conflict under all three uniqueness strategies:
        ``UNIQUE_PER_LICENSE`` checks this license's rows exactly,
        ``UNIQUE_PER_POLICY`` joins licenses on the policy this one already
        belongs to, and ``UNIQUE_PER_ACCOUNT`` covers the account. So a genuine
        re-activation is always recoverable here. The only way the lookup comes
        back empty is that the conflict came from *another* license under one of
        the two wider scopes — and that machine must not be returned.

        Returning it would hand the caller a machine this license does not own,
        which it would then heartbeat and check out while this license's
        ``machines_count`` stayed at zero: exactly the seat-sharing the wider
        uniqueness scopes exist to prevent, per the server's own note that "a
        customer could register one fingerprint against N licenses and share
        seats". The caller could not reliably detect it, since the machine
        resource does not always carry a license id. The conflict is the honest
        answer, so the conflict is what is raised.

        (An empty lookup can also mean the credential lacks ``machine.read``, or
        that the row was deleted between the two calls. All three cases are
        reported the same way, because all three leave this method with no
        machine it can honestly return.)

        **The recovery path deliberately does not validate the license.**
        ``activate_machine`` deletes the machine it just created when validation
        comes back over-limit; applying that here would delete a pre-existing
        machine this call did not create — destroying a seat the caller never
        asked to touch. Validate separately with
        ``TamgaClient.licenses.validate_by_id`` if the verdict matters, and
        decide for yourself what to do with it.

        Args:
            license_id: The license to activate the machine against.
            fingerprint: The machine's unique fingerprint, a string or a
                ``HardwareFingerprint``; see ``activate_machine``.
            scope: As ``activate_machine``. Applies to a *newly created* machine
                only; a recovered one is not validated.
            **attrs: Additional optional machine attributes, as
                ``activate_machine``. They are **not** applied to a machine
                recovered on the conflict path — that row already exists with
                whatever attributes it was created with. Use ``update`` if they
                need to be brought into line.

        Returns:
            The newly created machine, or the existing one that caused the
            conflict.

        Raises:
            tamga.errors.FingerprintTakenError: If no machine with this
                fingerprint exists on this license — most often because the
                conflict came from another license under a wider uniqueness
                scope, which is a rejection to respect rather than recover from.
            tamga.errors.MachineOverLimitError: As ``activate_machine``, on the
                creation path only.
        """
        try:
            return self.activate_machine(license_id, fingerprint, scope=scope, **attrs)
        except FingerprintTakenError as conflict:
            fingerprint_value = _fingerprint_value(fingerprint)
            existing = self._resolve_taken_fingerprint(conflict, license_id, fingerprint_value)
            if existing is not None:
                return existing
            raise FingerprintTakenError(
                status=conflict.status,
                code=conflict.code,
                detail=(
                    f"{conflict.detail} — and no machine with this fingerprint could be "
                    f"resolved on this license: the conflict came from another license "
                    f"under a wider machine-uniqueness scope, or the row was removed "
                    f"between the two calls. Another license's machine is deliberately "
                    f"not returned — this license does not own it, and using it would "
                    f"consume a seat the license never paid for"
                ),
                pointer=conflict.pointer,
                meta=conflict.meta,
            ) from conflict

    def _resolve_taken_fingerprint(
        self, conflict: FingerprintTakenError, license_id: UUID, fingerprint: str
    ) -> MachineResource | None:
        """Find the machine a ``FINGERPRINT_TAKEN`` refused to duplicate.

        Fast path first: a same-license conflict names the machine in
        ``meta.machineId`` (``FingerprintTakenError.existing_machine_id``), so
        one ``get`` replaces the paginated search. The search is the fallback
        for a pre-patch server, for a conflict that carried no ``meta``, for
        the race where the named row was deleted between the two calls (the
        ``get`` answers 404), and for the fast path naming a machine whose
        fingerprint does not actually match — ``MachinesClient.get`` is
        account-scoped, not license-scoped, so ``meta.machineId`` is only the
        server's say-so until checked against ``fingerprint`` here. In every
        one of those cases the search finds nothing and the caller re-raises
        the conflict, never a 404 or a wrongly-adopted machine. Any other
        failure of the ``get`` propagates. Only a same-license conflict
        carries ``meta``, so a fingerprint-matched adoption is always this
        license's own seat; the search keeps the ``license_id`` scoping for
        the same reason.
        """
        machine_id = conflict.existing_machine_id
        if machine_id is not None:
            try:
                existing = self.get(machine_id)
            except NotFoundError:
                existing = None
            if existing is not None and existing.fingerprint == fingerprint:
                return existing
        return self.find_by_fingerprint(fingerprint, license_id=license_id)

    def ping_heartbeat(self, machine_id: UUID) -> MachineResource:
        """``POST /machines/{id}/actions/ping-heartbeat``, no body. Sets ``last_heartbeat_at``.

        A bare, unconditional ``UPDATE`` server-side, with no liveness
        precondition: it revives a machine whose window had long since lapsed
        just as readily as it refreshes a live one, and it is safe to repeat
        (it is retried after a ``429``; see ``_is_retryable``). The only
        response that means the row is really gone is ``404`` —
        ``tamga.errors.NotFoundError`` — which is the signal to re-activate.

        Warning:
            **Do not branch on the returned ``heartbeat_status``.** The server
            derives it from the very ``last_heartbeat_at`` this call just set
            to ``NOW()``, so the computed age is ~0 and the answer is always
            ``ALIVE`` or ``RESURRECTED``. A ping can never report ``DEAD`` —
            not because ``DEAD`` is unreachable in general, but because this
            route's own write rules it out. To read a machine's true heartbeat
            state, check out a machine file: ``check_out`` resolves the row
            without writing to it, and the status it embeds can be ``DEAD``
            (see ``HeartbeatStatus``).

        Note:
            The ``next_heartbeat_at`` on this response is computed without
            joining the policy, so it is not a trustworthy source for a ping
            schedule. Size the interval from the policy's
            ``heartbeat_duration`` instead.
        """
        data = _send_request(
            self._http, self._config, "POST", f"/machines/{machine_id}/actions/ping-heartbeat"
        )
        return _parse_machine_resource(data)

    def ping_heartbeat_with_sequence(
        self, machine_id: UUID, identity: InstallationIdentity
    ) -> HeartbeatSequence:
        """``ping_heartbeat`` carrying the installation's heartbeat sequence.

        Sends the value stored in ``identity`` and a per-process boot nonce, and
        **saves the server's next value before returning**, holding the storage
        lock from reading the value until then. The server detects a clone from
        conflicting values presented by different boots, not from the boot
        changing.

        Raises:
            tamga.errors.InstallationIdentityError: If the identity cannot be read
                or saved. A failed save carries the server's answer in
                ``heartbeat``.
        """
        with identity.exclusive() as (record, save):
            data, meta = _send_request_with_meta(
                self._http,
                self._config,
                "POST",
                f"/machines/{machine_id}/actions/ping-heartbeat",
                json_body={"meta": {"sequence": record.sequence, "boot": process_boot_nonce()}},
            )
            result = HeartbeatSequence(
                machine=_parse_machine_resource(data),
                sequence_status=meta.get("sequence_status"),
            )
            sequence = meta.get("sequence")
            if is_sequence_value(sequence) and sequence != record.sequence:
                try:
                    save(replace(record, sequence=sequence))
                except InstallationIdentityError as exc:
                    raise InstallationIdentityError(
                        kind=exc.kind, detail=exc.detail, heartbeat=result
                    ) from exc
            return result

    def reset_heartbeat(self, machine_id: UUID) -> MachineResource:
        """``POST /machines/{id}/actions/reset-heartbeat``, no body. Rewinds to ``NOT_STARTED``.

        Warning:
            **Always ``403`` under license-key auth.** This route is gated on
            the caller's *role* (admin / developer / product token /
            environment token), not merely on a permission, and a license-key
            credential holds none of them — unlike ``ping_heartbeat``, which is
            permission-only and works. Server-side this is the only way to
            unstick a machine with a wedged heartbeat job, so an embedded
            license-key client cannot perform that recovery at all; it needs a
            privileged token.
        """
        data = _send_request(
            self._http, self._config, "POST", f"/machines/{machine_id}/actions/reset-heartbeat"
        )
        return _parse_machine_resource(data)

    def check_out(
        self,
        machine_id: UUID,
        encrypt: bool | None = None,
        ttl: int | None = None,
        *,
        as_bytes: bool = False,
    ) -> bytes | MachineFileResource:
        """``GET``/``POST /machines/{id}/actions/check-out``.

        Client-side ``ttl`` pre-check mirrors server validation (``> 0`` and
        ``<= 31536000``) before sending, though the server remains
        authoritative and still returns ``422 TTL_INVALID`` on violation.

        ``encrypt=None`` (the default) means encrypted under licence-key auth
        and plain otherwise, as ``LicensesClient.check_out``. The server caps
        ``exp`` at the licence's expiry and applies no default ``ttl``.

        Note:
            Same ``as_bytes`` switch as ``LicensesClient.check_out``. Machine-file
            ``alg`` is ``base64+ml-dsa-87`` or
            ``aes-256-gcm+ml-dsa-87``, as for license
            files — verify them with ``tamga.checkout.machine_file.MachineFile``
            (or ``tamga.checkout.verify_license_and_machine``), passing the
            license's own ``scheme``.

        Raises:
            tamga.errors.TtlInvalidError: If ``ttl`` fails the client-side
                pre-check (or the server rejects it anyway).
            tamga.errors.EncryptionRequiredError: On ``422 ENCRYPTION_REQUIRED``.
            tamga.errors.LicenseSuspendedError: On ``422 LICENSE_SUSPENDED``.
            tamga.errors.LicenseExpiredError: On ``422 LICENSE_EXPIRED``.
        """
        encrypt = _default_encrypt(self._config, encrypt)
        if ttl is not None and not (0 < ttl <= MAX_CHECKOUT_TTL_SECONDS):
            raise TtlInvalidError(
                status=422,
                code="TTL_INVALID",
                detail=f"ttl must be > 0 and <= {MAX_CHECKOUT_TTL_SECONDS}, got {ttl}",
            )

        params: dict[str, Any] = {"encrypt": str(encrypt).lower()}
        if ttl is not None:
            params["ttl"] = ttl

        if as_bytes:
            headers: dict[str, str] = {
                "Tamga-Version": sanitize_tamga_version(self._config.api_version),
                "Accept": "application/octet-stream",
            }
            request_params: dict[str, Any] = dict(params)
            if self._config.default_auth is not None:
                apply_auth(headers, request_params, self._config.default_auth)

            response = _client_request(
                self,
                "GET",
                f"/machines/{machine_id}/actions/check-out",
                params=request_params,
                headers=headers,
            )
            if response.status_code >= 400:
                raise parse_error_envelope(response.status_code, response.content)
            return response.content

        body = {"meta": {"encrypt": encrypt, "ttl": ttl}}
        data = _send_request(
            self._http,
            self._config,
            "POST",
            f"/machines/{machine_id}/actions/check-out",
            json_body=body,
        )
        attrs = data.get("attributes", {})
        return MachineFileResource(
            certificate=attrs.get("certificate", ""),
            algorithm=attrs.get("algorithm", ""),
            includes=attrs.get("includes", []),
            ttl=attrs.get("ttl"),
            expiry=attrs.get("expiry"),
            issued=attrs.get("issued", ""),
        )

    def generate_offline_proof(
        self, machine_id: UUID, dataset: dict[str, Any] | None = None
    ) -> Any:
        """``POST /machines/{id}/actions/generate-offline-proof``.

        Returns a ``tamga.proof.ProofResult`` holding the ``v3.`` proof
        (``meta.proof``): ML-DSA-87, time- and licence-bound, always
        signed with the account key. Verify it with ``ProofResult.verify`` or
        ``tamga.proof.verify_offline_proof_v3``. Send a fresh random ``dataset``
        nonce per request; it is verified against the signed ``dataset``. The
        server refuses a proof for a suspended licence
        (``422 LICENSE_SUSPENDED``) and for an expired one under
        ``REVOKE_ACCESS`` (``422 LICENSE_EXPIRED``). Servers older than API 0.6.0
        issue ``v1x0``/``v2`` proofs, which this SDK no longer accepts.

        Warning:
            **Always ``403`` under license-key auth**, same role gate as
            ``reset_heartbeat`` — the license-key credential holds the
            ``machine.proofs.generate`` permission but not an accepted role.
            Generate proofs with a privileged token.
        """
        body = {"meta": {"dataset": dataset or {}}}
        response = _client_request(
            self,
            "POST",
            f"/machines/{machine_id}/actions/generate-offline-proof",
            json=body,
            headers=self._json_headers(),
        )
        parsed = parse_response(response)
        meta = _raw_response_meta(response)
        machine = _parse_machine_resource(parsed.data)
        proof_raw = meta.get("proof", "")

        return ProofResult.parse(
            proof_raw,
            account_id=UUID(str(self._config.account_id)),
            machine_id=machine.id,
            fingerprint=machine.fingerprint,
            dataset=dataset or {},
        )

    def _json_headers(self) -> dict[str, str]:
        headers = {
            "Tamga-Version": sanitize_tamga_version(self._config.api_version),
            "Content-Type": "application/vnd.api+json",
        }
        request_params: dict[str, Any] = {}
        if self._config.default_auth is not None:
            apply_auth(headers, request_params, self._config.default_auth)
        return headers


@dataclass
class ComponentsClient:
    """Namespaced client for ``/components`` endpoints. Access via ``TamgaClient.components``."""

    _http: httpx.Client
    _config: TamgaConfig

    def create(
        self,
        machine_id: UUID,
        fingerprint: str,
        name: str,
        metadata: dict[str, Any] | None = None,
    ) -> ComponentResource:
        """``POST /components`` — **flat request body, not a JSON:API envelope**.

        The handler deserializes into a plain struct
        (``CreateComponentBody { machine_id, fingerprint, name, metadata }``),
        so the fields go at the top level::

            {"machine_id": "...", "fingerprint": "...", "name": "...", "metadata": {}}

        Note:
            **The response is still enveloped**, and the asymmetry is real
            server behaviour rather than an inconsistency to smooth over. The
            request is flat; the reply is ``{"data": {"id", "type",
            "attributes"}}`` and is parsed as such. Nor can the request shape be
            inferred from a sibling endpoint: ``POST /machines`` and
            ``PATCH /machines/{id}`` genuinely do take an envelope. It is a
            per-endpoint fact, and the only reliable way to know is the
            handler's own body struct.

            This SDK previously sent the envelope here. Every call failed
            deserialization on the three required fields — ``machine_id``,
            ``fingerprint`` and ``name`` carry no ``serde`` default — so the
            server answered ``422`` and no component could be created at all.

        Args:
            machine_id: The machine this component belongs to.
            fingerprint: Component fingerprint, unique per
                ``(account_id, machine_id, fingerprint)``.
            name: Required display name.
            metadata: Optional metadata. Omitted from the body when ``None``;
                the server defaults the column rather than rejecting the
                request.

        Returns:
            The created component.

        Raises:
            tamga.errors.FingerprintTakenError: On ``409 FINGERPRINT_TAKEN``
                for a duplicate ``(account_id, machine_id, fingerprint)``.
            tamga.errors.NotFoundError: If the machine does not exist in the
                account — the handler resolves it before inserting.
        """
        body: dict[str, Any] = {
            "machine_id": str(machine_id),
            "fingerprint": fingerprint,
            "name": name,
        }
        if metadata is not None:
            body["metadata"] = metadata
        data = _send_request(self._http, self._config, "POST", "/components", json_body=body)
        return _parse_component_resource(data)

    def list(
        self, machine_id: UUID, limit: int | None = None, after: str | None = None
    ) -> Page[ComponentResource]:
        """``GET /machines/{id}/components``, keyset-paginated (``limit``/``page[after]``).

        This is the one list route where ``page[after]`` really works, so a
        caller can page through it to completion.

        When ``limit`` is omitted the SDK sends the server maximum (100)
        explicitly rather than letting the server apply its own default of 25.
        Without a known page size there is no way to tell a full page from the
        last one, so an omitted ``limit`` used to return ``next_after=None``
        after 25 rows and silently look complete.
        """
        effective_limit = limit if limit is not None else MAX_PAGE_SIZE
        params: dict[str, Any] = {"limit": effective_limit}
        if after is not None:
            params["page[after]"] = after
        response = _send_request_raw(
            self._http,
            self._config,
            "GET",
            f"/machines/{machine_id}/components",
            params=params,
        )
        items = [_parse_component_resource(d) for d in (response.data or [])]
        return Page(items=items, next_after=_next_after_cursor(items, effective_limit))


@dataclass
class ProcessesClient:
    """Namespaced client for ``/processes`` endpoints. Access via ``TamgaClient.processes``."""

    _http: httpx.Client
    _config: TamgaConfig

    def create(
        self, machine_id: UUID, pid: str, metadata: dict[str, Any] | None = None
    ) -> ProcessResource:
        """``POST /processes`` — **flat request body, not a JSON:API envelope**.

        The handler deserializes into a plain struct
        (``CreateProcessBody { machine_id, pid, metadata }``), so the fields go
        at the top level::

            {"machine_id": "...", "pid": "4242", "metadata": {}}

        ``pid`` must be a ``str`` on the wire — reject non-string input at
        this boundary rather than silently ``str()``-coercing it, so callers
        don't accidentally build the wrong wire type upstream.

        Note:
            **The response is still enveloped**, same asymmetry as
            ``ComponentsClient.create``, and same reason it cannot be inferred
            from ``POST /machines``, which really does take an envelope.

            This SDK previously sent the envelope here. ``machine_id`` and
            ``pid`` carry no ``serde`` default, so every call failed
            deserialization and the server answered ``422``.

        Args:
            machine_id: The machine this process belongs to.
            pid: Process ID, as a **string**.
            metadata: Optional metadata. Omitted from the body when ``None``.

        Returns:
            The created process.

        Raises:
            TypeError: If ``pid`` is not a ``str`` (e.g. an ``int`` was passed).
            tamga.errors.PidTakenError: On ``409 PID_TAKEN`` for a duplicate
                PID on this machine.
            tamga.errors.TooManyProcessesError: On ``422 TOO_MANY_PROCESSES``
                if the license is at its process limit.
        """
        if not isinstance(pid, str):
            raise TypeError(f"pid must be a str, got {type(pid).__name__}: {pid!r}")

        body: dict[str, Any] = {"machine_id": str(machine_id), "pid": pid}
        if metadata is not None:
            body["metadata"] = metadata
        data = _send_request(self._http, self._config, "POST", "/processes", json_body=body)
        return _parse_process_resource(data)

    def ping(self, process_id: UUID) -> ProcessResource:
        """``POST /processes/{id}/actions/ping``, no body."""
        data = _send_request(
            self._http, self._config, "POST", f"/processes/{process_id}/actions/ping"
        )
        return _parse_process_resource(data)

    def delete(self, process_id: UUID) -> None:
        """``DELETE /processes/{process_id}`` — remove a process row. ``204``, no body.

        **Nothing on the server deletes these rows for you.** A 30s process
        heartbeat window exists and a process reaper was written, but no
        scheduled job runs it, so a crashed or exited process keeps its row —
        and with it its slot against the policy's ``max_processes`` — forever.
        The count only ever grows, and a long-lived install eventually
        activates into ``TOO_MANY_PROCESSES`` for processes that stopped
        running months earlier.

        So this is not an optional tidy-up: an application that creates
        processes has to delete them, and the natural place is wherever it
        already tears the process down. ``ProcessHeartbeatScheduler.dispose``
        pairs stopping the ping loop with this call for exactly that reason.

        Args:
            process_id: The process row to delete.

        Raises:
            tamga.errors.NotFoundError: If the row does not exist — including
                when it was already deleted. ``dispose`` tolerates that;
                this method does not, because a caller deleting a specific id
                usually wants to know it was not there.
        """
        _send_request(self._http, self._config, "DELETE", f"/processes/{process_id}")

    def list(
        self, machine_id: UUID, limit: int | None = None, after: str | None = None
    ) -> Page[ProcessResource]:
        """``GET /machines/{id}/processes``, keyset-paginated (``limit``/``page[after]``).

        Keyset paging genuinely works here — the cursor reaches the query and
        narrows it — so unlike ``EntitlementsClient.list`` this page really can
        be followed to completion by feeding ``next_after`` back as ``after``.
        Note that puts it on the opposite pagination scheme from
        ``MachinesClient.list``, which is offset-based and returns an
        ``OffsetPage``.

        As with ``ComponentsClient.list``, an omitted ``limit`` sends the server
        maximum (100) rather than letting the server apply its own default of
        25: the next-page cursor is synthesized from ``len(items) == limit``, so
        without a known page size a truncated page is indistinguishable from the
        last one.

        Args:
            machine_id: The machine whose processes to list.
            limit: Page size, clamped server-side to 1..100.
            after: Cursor from a previous page's ``next_after``.

        Returns:
            One page of processes, with a synthesized ``next_after``.
        """
        effective_limit = limit if limit is not None else MAX_PAGE_SIZE
        params: dict[str, Any] = {"limit": effective_limit}
        if after is not None:
            params["page[after]"] = after
        response = _send_request_raw(
            self._http,
            self._config,
            "GET",
            f"/machines/{machine_id}/processes",
            params=params,
        )
        items = [_parse_process_resource(d) for d in (response.data or [])]
        return Page(items=items, next_after=_next_after_cursor(items, effective_limit))


@dataclass
class EntitlementsClient:
    """Namespaced client for ``/entitlements`` endpoints. Access via ``TamgaClient.entitlements``."""  # noqa: E501

    _http: httpx.Client
    _config: TamgaConfig

    def list(
        self, license_id: UUID, limit: int | None = None, after: str | None = None
    ) -> Page[Entitlement]:
        """``GET /licenses/{license_id}/entitlements`` — not paginable.

        The listing is a union of the license's direct entitlements and the
        ones inherited from its policy, so the server dropped keyset paging on
        this route: ``page[after]`` is accepted for wire compatibility and then
        **ignored**, and ``limit`` (max 100) is the only thing bounding the
        response.

        Consequences a caller has to live with:

        - ``Page.next_after`` is always ``None`` here. It cannot be anything
          else: every "next page" would repeat the first one verbatim.
        - A license with more than 100 effective entitlements **cannot be
          enumerated in full** through this endpoint, so a negative
          ``has_entitlement`` answer is only authoritative below that ceiling.
        - ``after`` is retained on the signature (removing it would break
          callers) but is not sent.

        Each item carries ``Entitlement.inherited``: ``True`` when the license
        holds it through its policy rather than directly. Inherited
        entitlements cannot be detached, and ``get()`` returns ``404`` for
        them — see ``get``.
        """
        params: dict[str, Any] = {"limit": limit if limit is not None else MAX_PAGE_SIZE}
        response = _send_request_raw(
            self._http,
            self._config,
            "GET",
            f"/licenses/{license_id}/entitlements",
            params=params,
        )
        items = [_parse_entitlement(d) for d in (response.data or [])]
        return Page(items=items, next_after=None)

    def get(self, license_id: UUID, entitlement_id: UUID) -> Entitlement:
        """``GET /licenses/{license_id}/entitlements/{entitlement_id}``.

        Despite the URL shape, returns a full ``Entitlement`` resource, not
        a lightweight junction record.

        Warning:
            Resolves **direct attachments only**. This route queries the
            license-entitlement join table alone, so an entitlement that
            ``list()`` returned with ``inherited=True`` raises
            ``tamga.errors.NotFoundError`` here. List-then-get-each is not a
            valid pattern against this resource; read the fields off the list
            response instead.
        """
        data = _send_request(
            self._http,
            self._config,
            "GET",
            f"/licenses/{license_id}/entitlements/{entitlement_id}",
        )
        return _parse_entitlement(data)

    def list_all(self, license_id: UUID) -> builtins.list[Entitlement]:
        """Fetch this license's entitlements — a single request, capped at 100.

        Internal helper backing ``LicenseResource.refresh_entitlements()``'s
        fetcher.

        This used to loop on ``page[after]`` until it saw a short page. The
        server ignores ``page[after]`` on this route (see ``list``), so a
        license with 100 or more effective entitlements returned the identical
        full page forever: an unbounded loop that never terminated and grew
        ``items`` until the process ran out of memory. There is no cursor to
        follow, so there is no loop.

        Warning:
            Truncates silently at 100 effective entitlements — the server
            offers no way to read past that on this route, and exposes no total
            count to detect it with.

        Note:
            Return type is spelled ``builtins.list[Entitlement]`` rather
            than the bare ``list[Entitlement]`` used elsewhere in this file
            — inside this class, the sibling method named ``list`` shadows
            the builtin ``list`` name for mypy's postponed-annotation
            resolution (``from __future__ import annotations``), so a bare
            ``list[Entitlement]`` here resolves to "the ``list`` method used
            as a type" instead of the builtin generic.
        """
        return self.list(license_id, limit=MAX_PAGE_SIZE).items

    def increment_entitlement_usage(
        self, license_id: UUID, entitlement_id: UUID, increment: int | None = None
    ) -> Entitlement:
        """``POST /licenses/{license_id}/entitlements/{entitlement_id}/actions/increment``.

        Advances a ``kind: "meter"`` entitlement's ``current_value`` by
        ``increment``. Mirrors ``MachinesClient.ping_heartbeat``'s shape:
        returns the full, fresh ``Entitlement`` so the caller sees the
        updated ``current_value``/``max_value`` without a second round trip.

        Args:
            license_id: The license the entitlement is attached to.
            entitlement_id: The entitlement (meter) to increment.
            increment: Amount to add. Omitted/``None`` sends no body, which
                the server defaults to ``1``; a ``0`` or negative value is
                raised to ``1`` server-side rather than rejected.

        Returns:
            The entitlement with its updated ``current_value``.

        Raises:
            tamga.errors.NotFoundError: The entitlement is only inherited via
                the license's policy (no direct attachment to increment), or
                doesn't exist.
            tamga.errors.MeterLimitExceededError: ``422
                METER_LIMIT_EXCEEDED`` — ``current_value + increment`` would
                exceed ``max_value``. Carries ``meta.entitlement_id``.
        """
        body: dict[str, Any] | None = {"increment": increment} if increment is not None else None
        data = _send_request(
            self._http,
            self._config,
            "POST",
            f"/licenses/{license_id}/entitlements/{entitlement_id}/actions/increment",
            json_body=body,
        )
        return _parse_entitlement(data)

    def decrement_entitlement_usage(
        self, license_id: UUID, entitlement_id: UUID, decrement: int | None = None
    ) -> Entitlement:
        """``POST /licenses/{license_id}/entitlements/{entitlement_id}/actions/decrement``.

        Same shape as :meth:`increment_entitlement_usage`, in reverse.
        ``current_value`` floors at ``0`` — it never goes negative.

        Args:
            license_id: The license the entitlement is attached to.
            entitlement_id: The entitlement (meter) to decrement.
            decrement: Amount to subtract. Omitted/``None`` sends no body,
                which the server defaults to ``1``; a ``0`` or negative value
                is raised to ``1`` server-side rather than rejected.

        Returns:
            The entitlement with its updated ``current_value``.

        Raises:
            tamga.errors.NotFoundError: The entitlement is only inherited via
                the license's policy (no direct attachment to decrement), or
                doesn't exist.
        """
        body: dict[str, Any] | None = {"decrement": decrement} if decrement is not None else None
        data = _send_request(
            self._http,
            self._config,
            "POST",
            f"/licenses/{license_id}/entitlements/{entitlement_id}/actions/decrement",
            json_body=body,
        )
        return _parse_entitlement(data)

    def reset_entitlement_usage(self, license_id: UUID, entitlement_id: UUID) -> Entitlement:
        """``POST /licenses/{license_id}/entitlements/{entitlement_id}/actions/reset``, no body.

        Resets a ``kind: "meter"`` entitlement's ``current_value`` to ``0``.

        Args:
            license_id: The license the entitlement is attached to.
            entitlement_id: The entitlement (meter) to reset.

        Returns:
            The entitlement with ``current_value`` reset to ``0``.

        Raises:
            tamga.errors.NotFoundError: The entitlement is only inherited via
                the license's policy (no direct attachment to reset), or
                doesn't exist.
        """
        data = _send_request(
            self._http,
            self._config,
            "POST",
            f"/licenses/{license_id}/entitlements/{entitlement_id}/actions/reset",
        )
        return _parse_entitlement(data)


def _next_after_cursor(items: list[Any], limit: int | None) -> str | None:
    """Compute the keyset-pagination cursor for the next page, if any.

    No ``links``/cursor metadata is exposed by the server today beyond the
    page contents themselves. Rather than always returning a cursor (which
    would force every caller — including ``EntitlementsClient.list_all`` —
    into an extra round trip just to confirm an empty trailing page), this
    uses the standard keyset-pagination heuristic: a full page (``len(items)
    == limit``) might have more after it; a short page (``len(items) <
    limit``, including empty) is the last page. When no ``limit`` was
    supplied, there is no way to detect a "full" page, so this always
    returns ``None`` (i.e. treats the single unpaginated call as complete).
    Callers inside this module never hit that branch any more: they pass the
    page size they actually sent, defaulting to ``MAX_PAGE_SIZE``, precisely so
    a truncated page is detectable.
    """
    if not items or limit is None or len(items) < limit:
        return None
    last = items[-1]
    return str(last.id)


@dataclass
class AccountsClient:
    """Namespaced client for account-level endpoints. Access via ``TamgaClient.accounts``."""

    _http: httpx.Client
    _config: TamgaConfig

    def list_signing_keys(self) -> builtins.list[SigningKey]:
        """``GET /signing-keys`` — every signing key the account has held.

        Current **and retired**, newest first (``ORDER BY created_at DESC, kid
        ASC``). Retired keys are included by design: a client holding an offline
        file signed before the last rotation needs the key that signed it, and
        without it the only options are to fail verification or to accept any key
        at all — the second of which defeats signing entirely.

        Only public halves come back. ``PublishedSigningKey`` has no field for a
        private key, so one cannot leak through this route even if the query were
        changed to select it.

        Warning:
            **Trust anchor.** A key set fetched at runtime is only trustworthy in a
            backend the vendor controls. An application installed on a customer's
            machine or site must verify only against keys compiled into its
            build, and must never merge fetched keys into that set — merging lets
            a rogue host, a TLS-intercepting proxy or an edited config inject the
            attacker's own key and sign any licence. Rotation is handled by
            shipping the new public key in a release *before* rotating, and
            keeping retired keys in the set. Use this method in vendor backends
            and in build tooling that produces the pinned list.

        Warning:
            **Answers ``403`` under license-key auth.** The route requires
            ``account.read`` (``accounts/policy.rs:16-18``), which
            ``Role::LicenseToken`` does not hold
            (``shared/authz/mod.rs:241-267``) — and there is no second route
            serving the same resource under a permission it does hold, unlike
            ``policies.get`` and ``licenses.get_policy``. An embedded client
            authenticating with a license key cannot call this, which is
            consistent with the rule above: build the key set it verifies
            against with ``SigningKeySet.from_public_keys([...])`` from keys
            compiled into your application.

        Note:
            **An empty list marks a server older than API 0.6.0.** Every account
            publishes its active ML-DSA-87 key from creation, so a current server
            never answers ``[]``.

        Returns:
            The published keys. ``algorithm`` is ``"ml_dsa_87"`` on every row
            and ``public_key`` is the base64 of the 2614-byte SPKI DER.

        Raises:
            tamga.errors.ForbiddenError: If the credential lacks
                ``account.read`` — the normal outcome for a license key.
        """
        response = _send_request_raw(self._http, self._config, "GET", "/signing-keys")
        return [_parse_signing_key_resource(d) for d in (response.data or [])]

    def signing_key_set(self) -> SigningKeySet:
        """The account's published keys, as a set ready to verify offline files with.

        Convenience over :meth:`list_signing_keys` — same request, same
        caveats (notably the ``403`` under license-key auth), wrapped for
        ``LicenseFile.verify_with_key_set`` / ``MachineFile.verify_with_key_set``.

        **Trust anchor: use this in a vendor-controlled backend only.** A key set
        fetched at runtime is only trustworthy there. An application installed on
        a customer's machine or site must verify only against keys compiled into
        its build and must never merge fetched keys into that set (a rogue host,
        a TLS-intercepting proxy or an edited config could inject the attacker's
        own key and sign any licence). Ship a new public key in a release
        *before* rotating, and keep retired keys in the set.

        Returns:
            The key set. Possibly empty; see :meth:`list_signing_keys`.
        """
        return SigningKeySet(self.list_signing_keys())


@dataclass
class PoliciesClient:
    """Namespaced client for ``/policies`` endpoints. Access via ``TamgaClient.policies``."""

    _http: httpx.Client
    _config: TamgaConfig

    def get(self, policy_id: UUID) -> PolicyResource:
        """``GET /policies/{policy_id}``.

        Warning:
            **Answers ``403`` under license-key auth.** This route authorizes on
            the ``policy.read`` permission, which is not among the permissions a
            license credential is granted — unlike ``license.read``, which is.
            An embedded client authenticating with a license key must read the
            policy through ``TamgaClient.licenses.get_policy(license_id)``
            instead, which returns the identical resource by way of a route
            gated on ``license.read``. This method exists for callers holding a
            privileged token, and for the case where the policy id is known but
            no license id is.

        Args:
            policy_id: The policy to read.

        Returns:
            The policy resource. It carries no ``max_memory``/``max_disk``;
            the server omits both from every policy response.

        Raises:
            tamga.errors.ForbiddenError: If the credential lacks ``policy.read``
                — which is the normal outcome for a license key.
            tamga.errors.NotFoundError: If no such policy exists in the account.
        """
        data = _send_request(self._http, self._config, "GET", f"/policies/{policy_id}")
        return _parse_policy_resource(data)


@dataclass
class ReleasesClient:
    """Namespaced client for ``/releases`` endpoints. Access via ``TamgaClient.releases``."""

    _http: httpx.Client
    _config: TamgaConfig

    def list(
        self,
        *,
        page_number: int = 1,
        page_size: int | None = None,
        product_id: UUID | None = None,
        channel: str | None = None,
        status: str | None = None,
    ) -> OffsetPage[ReleaseResource]:
        """``GET /releases`` — **offset**-paginated, filtered.

        A licence sees only the releases it may reach (published, admitted by
        the product's distribution strategy and by its own entitlements), and
        ``total`` counts only those.

        Args:
            page_number: 1-based page to fetch.
            page_size: Rows per page, clamped server-side to 1..100. Defaults to
                the maximum.
            product_id: Restrict to one product, sent as ``filter[product]``.
                Another product than a confined credential's own is ``404``.
            channel: Restrict to one channel, sent as ``filter[channel]``.
            status: Restrict to one status (``"DRAFT"``, ``"PUBLISHED"`` or
                ``"YANKED"``), sent as ``filter[status]``.

        Returns:
            One page of releases plus the server's own page metadata.
        """
        params: dict[str, Any] = {
            "page[number]": page_number,
            "page[size]": page_size if page_size is not None else MAX_PAGE_SIZE,
        }
        if product_id is not None:
            params["filter[product]"] = str(product_id)
        if channel is not None:
            params["filter[channel]"] = channel
        if status is not None:
            params["filter[status]"] = status
        data, meta = _send_request_with_meta(
            self._http, self._config, "GET", "/releases", params=params
        )
        number, size, total, total_pages = _parse_page_meta(meta)
        return OffsetPage(
            items=[_parse_release_resource(d) for d in (data or [])],
            page_number=number,
            page_size=size,
            total=total,
            total_pages=total_pages,
        )

    def get(self, release_id: UUID) -> ReleaseResource:
        """``GET /releases/{release_id}`` — one release.

        Raises:
            tamga.errors.NotFoundError: If there is no such release, or this
                credential may not learn that there is.
            tamga.errors.ForbiddenError: If the release gate refuses the licence.
        """
        data = _send_request(self._http, self._config, "GET", f"/releases/{release_id}")
        return _parse_release_resource(data)

    def check_for_upgrade(
        self,
        *,
        product_id: UUID,
        platform: str,
        filetype: str,
        version: str,
        channel: str | None = None,
        constraint: str | None = None,
        package: str | None = None,
    ) -> ReleaseResource | None:
        """``GET /releases/actions/upgrade`` — the auto-updater's "is there a newer build?".

        Returning ``None`` means **"there is no update available to you"** — and
        that phrasing is exact, not cautious. The server answers ``204 No
        Content`` in two different situations and does so on purpose:

        1. No newer release exists; the caller is already current.
        2. A newer release *does* exist, but this license is not entitled to it
           — an expired license under an ``expiration_strategy`` that stops it
           receiving new builds.

        The server's own comment explains the second case: a denial there would
        leak "a newer version exists but you can't have it", and ``204`` is the
        honest answer for a license that is not entitled to move further. **No
        client-side way to tell the two apart exists, and none should.** Do not
        report ``None`` to a user as "you are up to date"; report it as "no
        update is available".

        A third outcome is distinct and does surface: a **suspended** license
        gets ``403``, not ``204``.

        The route uses optional authentication, so a product with an ``Open``
        distribution strategy is reachable with no credential at all — that is
        deliberate server-side, since otherwise every auto-updater in the field
        would break the moment its license lapsed. This SDK sends its configured
        credential anyway, per its "always send auth" rule; for a ``Licensed``
        product the credential is required, and for a ``Closed`` one only an
        admin, developer or product token is accepted.

        Args:
            product_id: The product to check for updates. Required.
            platform: Target platform string, e.g. ``"darwin-arm64"``. Required.
            filetype: Artifact file type, e.g. ``"dmg"``. Required. Note the
                server spells this ``filetype``, one word.
            version: The caller's **current** version, which the server compares
                against. Required.
            channel: Optional release channel to restrict to.
            constraint: Semver requirement the offered release must satisfy, e.g.
                ``">=1.0.0"``. **With none, the server offers patch releases
                only** (``~x.y.z`` of ``version``), so a newer minor release is
                never offered.
            package: Package key. With ``filetype="oci"``, restricts the offer
                to releases that carry an image of that package.

        With ``filetype="oci"`` and ``platform`` as ``os[/arch[/variant]]``
        (``"linux/amd64"``) releases that bind a container image are offered; a
        part left out matches any.

        ``version`` is plain semver: a ``v`` prefix is ``422 INVALID_VERSION``.

        Returns:
            The release to upgrade to, or ``None`` when nothing is available to
            this caller.

        Raises:
            tamga.errors.ForbiddenError: If the license is suspended, or the
                product's distribution strategy excludes this credential.
            tamga.errors.UnauthorizedError: If the product requires a credential
                and none was configured.
            tamga.errors.NotFoundError: If the product does not exist in the
                account.
        """
        params: dict[str, Any] = {
            "product": str(product_id),
            "platform": platform,
            "filetype": filetype,
            "version": version,
        }
        if channel is not None:
            params["channel"] = channel
        if constraint is not None:
            params["constraint"] = constraint
        if package is not None:
            params["package"] = package

        data = _send_request(
            self._http,
            self._config,
            "GET",
            "/releases/actions/upgrade",
            params=params,
        )
        # `204 No Content` parses to `None`; see the two meanings above.
        if data is None:
            return None
        return _parse_release_resource(data)


@dataclass
class ArtifactsClient:
    """Namespaced client for ``/artifacts`` endpoints. Access via ``TamgaClient.artifacts``.

    **Read and download only.** ``Role::LicenseToken``'s fixed permission set
    carries ``artifact.read`` and ``artifact.download``
    (``shared/authz/mod.rs:262-265``) and nothing else for this resource, so
    create, update, delete and upload are out of reach of a licence key and are
    not modelled. ``artifact.download`` was added to that role only recently;
    before it, every route here answered ``403`` to a licence key, which is why
    this SDK shipped without them.

    **A ``403`` here is not necessarily an auth misconfiguration.** The
    download action enforces the *owning release's* read gate on top of the
    permission — ``enforce_release_access`` checks distribution strategy,
    suspension, expiry and entitlement — so a licence key holding
    ``artifact.download`` is still refused the binary of a release it may not
    read. That gate exists precisely because granting the permission alone let
    a licence key pull a ``CLOSED`` release's bytes by asking for the payload
    instead of the release.

    ``list`` and ``get`` run the same release gate, and a licence does not see
    an artifact that has no finished upload.
    """

    _http: httpx.Client
    _config: TamgaConfig

    def list(
        self, release_id: UUID, limit: int | None = None, after: str | None = None
    ) -> Page[ArtifactResource]:
        """``GET /releases/{release_id}/artifacts``, keyset-paginated (``limit``/``page[after]``).

        Keyset paging genuinely works here — the cursor reaches the query,
        which orders by ``(created_at, id)`` ascending and seeks past the named
        row (``artifacts/queries.rs:31-60``). Unlike the entitlements listing,
        a caller can page this to completion.

        When ``limit`` is omitted the SDK sends the server maximum (100)
        explicitly rather than letting the server apply its own default of 25.
        Without a known page size there is no way to tell a full page from the
        last one.

        ``redirect_url`` is absent on every item; use ``get_download_url`` for
        the one artifact the caller actually wants.

        Args:
            release_id: The owning release.
            limit: Page size. Server clamps to ``[1, 100]``.
            after: Opaque cursor — the ``id`` of the last artifact seen.

        Returns:
            One page of artifacts plus the cursor for the next, if any.

        Raises:
            tamga.errors.ForbiddenError: If the caller lacks ``artifact.read``.
        """
        effective_limit = limit if limit is not None else MAX_PAGE_SIZE
        params: dict[str, Any] = {"limit": effective_limit}
        if after is not None:
            params["page[after]"] = after
        response = _send_request_raw(
            self._http,
            self._config,
            "GET",
            f"/releases/{release_id}/artifacts",
            params=params,
        )
        items = [_parse_artifact_resource(d) for d in (response.data or [])]
        return Page(items=items, next_after=_next_after_cursor(items, effective_limit))

    def get(self, artifact_id: UUID) -> ArtifactResource:
        """``GET /artifacts/{artifact_id}`` — one artifact's metadata.

        ``redirect_url`` is **absent** on this response; only the download
        action populates it. The owning release's read gate applies.

        Args:
            artifact_id: The artifact to read.

        Returns:
            The artifact, with ``redirect_url`` unset.

        Raises:
            tamga.errors.NotFoundError: If no such artifact exists in the account.
            tamga.errors.ForbiddenError: If the caller lacks ``artifact.read``.
        """
        data = _send_request(self._http, self._config, "GET", f"/artifacts/{artifact_id}")
        return _parse_artifact_resource(data)

    def get_download_url(self, artifact_id: UUID, *, ttl: int | None = None) -> ArtifactResource:
        """``GET /artifacts/{artifact_id}/actions/download?redirect=false`` — presign, don't follow.

        **``redirect=false`` is not optional here, and it is a security
        control rather than a convenience.** Left at its default the route
        answers ``303 See Other`` pointing at a short-lived presigned storage
        URL on a *different host*. An HTTP client that follows that redirect
        with the request's ``Authorization`` header still attached hands the
        licence key to the storage provider. This SDK avoids that two ways, and
        both must stay:

        1. It always sends ``redirect=false``, so the server returns the
           artifact resource with ``redirect_url`` populated and answers ``200``
           — there is no redirect to mishandle.
        2. The underlying ``httpx.Client`` is left at ``follow_redirects=False``
           (httpx's default, which ``TamgaClient`` does not override). Do not
           turn it on for this client. It is the backstop for (1), and
           ``test_artifacts.py`` pins both independently.

        Treat the returned ``redirect_url`` as a bearer credential with an
        expiry: anyone holding it can fetch the bytes until it lapses. Do not
        log it.

        Args:
            artifact_id: The artifact to presign.
            ttl: Lifetime of the presigned URL in **seconds**, within
                ``[60, 604800]`` (1 minute to 1 week). For licence-key and
                anonymous callers the URL lives at most 300 seconds whatever is
                asked; vendor and product tokens may ask for up to a week. Omitted means the
                server's own default of 300s — which is short, so presign
                near the point of use rather than in advance.

        Returns:
            The artifact with ``redirect_url`` populated.

        Raises:
            ValueError: If ``ttl`` is outside ``[60, 604800]``. Checked
                client-side to save a round trip; the server answers
                ``422 PRESIGN_TTL_INVALID`` for the same range.
            tamga.errors.ForbiddenError: If the caller lacks
                ``artifact.download`` — **or** if the owning release's read
                gate refuses it (distribution strategy, suspension, expiry,
                entitlement). The two are indistinguishable from the response,
                so do not report this to a user as a permissions problem.
            tamga.errors.NotFoundError: If the artifact, or the release owning
                it, does not exist in the account.
            tamga.errors.UnknownTamgaError: ``409 ARTIFACT_NOT_READY`` when a
                vendor asks for an artifact with no finished upload (other
                callers get ``404``).
            tamga.errors.StorageUnavailableError: If the server has no
                object-storage backend configured.
        """
        if ttl is not None and not (MIN_PRESIGN_TTL_SECONDS <= ttl <= MAX_PRESIGN_TTL_SECONDS):
            raise ValueError(
                f"ttl must be between {MIN_PRESIGN_TTL_SECONDS} and "
                f"{MAX_PRESIGN_TTL_SECONDS} seconds, got {ttl}"
            )
        params: dict[str, Any] = {"redirect": "false"}
        if ttl is not None:
            params["ttl"] = ttl
        response = _send_raw_response(
            self._http,
            self._config,
            "GET",
            f"/artifacts/{artifact_id}/actions/download",
            params=params,
        )
        if 300 <= response.status_code < 400:
            # The server ignored `redirect=false` and answered the `303` anyway.
            # Nothing follows it — see this method's docstring — but the caller
            # gets a named condition rather than a parse failure on an empty
            # body. `Location` is deliberately not echoed into the message: it
            # is a presigned URL, and error text ends up in logs.
            raise ArtifactDownloadError(
                status=response.status_code,
                code="ARTIFACT_DOWNLOAD_FAILED",
                detail=(
                    f"The download route answered {response.status_code} despite "
                    "redirect=false. The redirect was NOT followed, because doing so "
                    "would send the caller's credential to the storage host."
                ),
                pointer=None,
            )
        return _parse_artifact_resource(parse_response(response).data)

    def download(self, artifact_id: UUID, *, ttl: int | None = None) -> DownloadedBytes:
        """Presign, then fetch the bytes from storage **with no credentials attached**.

        The second request deliberately does **not** go through
        ``_send_raw_response``, which would apply ``config.default_auth``: the
        presigned URL carries its own signature, and adding a licence key to a
        request bound for a third-party storage host is exactly the leak the
        ``redirect=false`` handling exists to prevent. Redirects are not followed.

        The bytes are checked against the artifact's published size and
        ``checksum``; an artifact with no usable checksum is refused before
        anything is fetched. The whole artifact is held in memory: for anything
        large use ``download_to``, which streams.

        Note:
            ``TamgaConfig.timeout_seconds`` bounds each read, not the download.

        Args:
            artifact_id: The artifact to download.
            ttl: Presigned-URL lifetime in seconds, ``[60, 604800]``.

        Returns:
            The artifact's raw bytes, a ``bytes`` subclass with ``verified``.

        Raises:
            ValueError: If ``ttl`` is out of range.
            tamga.errors.ArtifactIntegrityError: If the bytes do not match the
                published size or checksum, or there is no usable checksum.
            tamga.errors.ArtifactDownloadError: If the artifact has no
                ``redirect_url`` (it was never uploaded, so the server had
                nothing to presign), or the storage host answered anything
                other than ``2xx``.
            tamga.errors.TamgaError: Any error from the presign call itself;
                see ``get_download_url``.
        """
        artifact, url = self._presigned(artifact_id, ttl)
        expected = expected_digest(artifact)
        buffer = io.BytesIO()
        with self._storage_chunks(url) as chunks:
            copy_verified(chunks, buffer, artifact, expected=expected)
        result = DownloadedBytes(buffer.getvalue())
        result.verified = True
        return result

    def download_to(
        self,
        artifact_id: UUID,
        destination: str | os.PathLike[str] | BinaryIO,
        *,
        ttl: int | None = None,
    ) -> ArtifactResource:
        """Stream an artifact to a file or a binary stream, verifying size and checksum.

        Success means both matched. A path receives the data through a temporary
        file that is renamed into place only then, so a failure leaves nothing
        behind and keeps an existing file. A stream is written as the bytes
        arrive; on failure a seekable one is truncated back, and a non-seekable
        one holds partial data the caller must discard. The check proves the
        bytes match what the API published, not who published them.

        Args:
            artifact_id: The artifact to download.
            destination: A file path (its directory must exist) or a writable
                binary stream.
            ttl: Presigned-URL lifetime in seconds, ``[60, 604800]``.

        Returns:
            The artifact resource.

        Raises:
            tamga.errors.ArtifactIntegrityError: On a mismatch, or when the
                artifact has no usable checksum (nothing is downloaded then).
            tamga.errors.ArtifactDownloadError: As ``download``.
        """
        artifact, url = self._presigned(artifact_id, ttl)
        expected_digest(artifact)
        with self._storage_chunks(url) as chunks:
            if isinstance(destination, (str, os.PathLike)):
                write_file_verified(chunks, destination, artifact)
            else:
                write_stream_verified(chunks, destination, artifact)
        return artifact

    def _presigned(self, artifact_id: UUID, ttl: int | None) -> tuple[ArtifactResource, str]:
        artifact = self.get_download_url(artifact_id, ttl=ttl)
        url = artifact.redirect_url
        if not url:
            raise ArtifactDownloadError(
                status=0,
                code="ARTIFACT_DOWNLOAD_FAILED",
                detail=(
                    "The download action returned no redirectUrl for artifact "
                    f"{artifact_id}; its status is {artifact.status!r} "
                    "(bytes exist only once it reads 'UPLOADED')."
                ),
                pointer=None,
            )
        return artifact, url

    @contextlib.contextmanager
    def _storage_chunks(self, url: str) -> Iterator[Iterator[bytes]]:
        """The body of a credential-free ``GET`` of ``url``, with transport errors scrubbed."""
        failure: httpx.HTTPError
        try:
            # No `headers=` and no `apply_auth`: nothing bound for the storage host
            # may carry the caller's credential.
            with self._http.stream("GET", url) as response:
                if response.status_code < 200 or response.status_code >= 300:
                    raise ArtifactDownloadError(
                        status=response.status_code,
                        code="ARTIFACT_DOWNLOAD_FAILED",
                        detail=(
                            f"Storage host answered {response.status_code} for the presigned "
                            "URL. A presigned URL is short-lived; presign again rather than "
                            "retrying the same URL."
                        ),
                        pointer=None,
                    )
                yield response.iter_bytes()
            return
        except httpx.HTTPError as exc:
            failure = _scrub_transport_error(exc, _credential_strings(self._config, {}, {}))
        raise failure


def _clamped_heartbeat_interval(interval: timedelta, default: timedelta) -> timedelta:
    """The interval a heartbeat scheduler will actually run at, given a requested one.

    Both schedulers accept an ``interval`` by hand, and neither can let it
    reach ``time.sleep`` unexamined — see ``MIN_HEARTBEAT_INTERVAL`` for the
    measurements, and why bounding the *rate* is the only guard that works.

    Two different substitutions, because the two inputs carry different
    intent:

    - **Non-positive** ``interval`` is replaced by ``default`` — the
      scheduler's own recommended interval. Zero or negative expresses no
      wish about rate at all; it is an unset value or a units error, and the
      recommended interval is the safest reading of nothing. It also keeps
      hand construction agreeing with ``HeartbeatScheduler.for_policy``,
      which lands on that same default for a policy whose
      ``heartbeat_duration`` is zero or negative (that column is read as
      unset by ``PolicyResource.effective_heartbeat_window_seconds``). A
      constructor that answered differently would make the two paths
      disagree about one policy.
    - **Positive but under a second** is raised to ``MIN_HEARTBEAT_INTERVAL``
      instead. That caller does have a wish — ping fast — and one second is
      the fastest this SDK will honour, so the floor is the smallest
      correction that respects it. Substituting the recommended interval
      here would overrule a deliberate 500ms by 400x on the machine
      scheduler and 20x on the process one.

    Both substitutions land on a bounded rate, which is the property that
    matters; that they land on *different* bounded values is about intent,
    not safety.

    Args:
        interval: The interval as requested by the caller.
        default: The scheduler's recommended interval, used for a
            non-positive request.

    Returns:
        ``default`` when ``interval`` is non-positive, otherwise ``interval``
        raised to at least ``MIN_HEARTBEAT_INTERVAL``.
    """
    if interval <= timedelta(0):
        return default
    return max(interval, MIN_HEARTBEAT_INTERVAL)


@dataclass
class HeartbeatScheduler:
    """Background-safe machine heartbeat ping loop.

    The default interval (~200s) is roughly 1/3 of the server's *default* 600s
    heartbeat window. That window is the license policy's
    ``heartbeat_duration`` and only falls back to 600s when it is unset, so
    against a policy with a shorter window the interval must be sized from the
    policy — a fixed 200s ping is not safe under, say, a 120s window. Use
    ``HeartbeatScheduler.for_policy`` to do that in one call rather than
    computing an interval by hand.

    **No heartbeat status ends this loop.** The loop pings until ``stop()`` is
    called, the caller's runtime cancels it, or the ping returns ``404`` — that
    last one being the only signal that the machine row is really gone.
    Nothing is read off the response to decide whether to continue, and nothing
    should be: the ping's own write makes its ``heartbeat_status`` always
    ``ALIVE`` or ``RESURRECTED`` (see ``MachinesClient.ping_heartbeat``), so a
    status check here is dead code at best.

    Even a ``DEAD`` learned elsewhere — machine checkout does report it
    truthfully, see ``tamga.models.machine.HeartbeatStatus`` — is not a reason
    to stop. It means the last ping is older than the window, which is precisely
    the situation the next ping fixes.

    Attributes:
        machine_id: The machine to ping.
        interval: Ping interval; defaults to
            ``MACHINE_HEARTBEAT_RECOMMENDED_INTERVAL``. Size it against the
            policy's ``heartbeat_duration`` when that is known — see
            ``for_policy``. Not honoured verbatim below one second: a
            non-positive value is replaced by that same default and a
            positive sub-second one is raised to ``MIN_HEARTBEAT_INTERVAL``
            — see ``__post_init__``.
        identity: When given, every ping carries the heartbeat sequence
            (``ping_heartbeat_with_sequence``); without it pings have no body.
        on_sequence_status: Called with the ``sequence_status`` and machine when
            the status is not ``OK`` (``ENROLLED`` included).
        on_sequence_error: Called when the identity cannot be read or saved, and
            the loop goes on; when it cannot be read, a heartbeat without the
            sequence is sent instead. Without it that error propagates like any
            other ping failure.
    """

    machines: MachinesClient
    machine_id: UUID
    interval: timedelta = field(default=MACHINE_HEARTBEAT_RECOMMENDED_INTERVAL)
    _stop: bool = field(default=False, repr=False, compare=False)
    identity: InstallationIdentity | None = None
    on_sequence_status: Callable[[str, MachineResource], None] | None = None
    on_sequence_error: Callable[[InstallationIdentityError], None] | None = None

    def __post_init__(self) -> None:
        """Hold ``interval`` at or above ``MIN_HEARTBEAT_INTERVAL``.

        ``for_policy`` cannot hand back an interval this guard would touch. A
        policy whose ``heartbeat_duration`` is zero or negative — which the
        column permits, having no positivity constraint, and which the server
        returns verbatim — is read as unset by
        ``PolicyResource.effective_heartbeat_window_seconds`` and falls back to
        600s, and ``heartbeat_interval_for_policy`` floors what is left at one
        second. Constructing this dataclass directly is an equally supported
        path and had no guard at all, so the same guarantee is applied here.

        **A sub-second interval is raised, not honoured.**
        ``interval=timedelta(milliseconds=500)`` becomes one second. That is a
        real behaviour change for a caller who asked for 500ms and meant it,
        and it is deliberate: what ``run_forever`` does with a sub-second
        interval is not a fast heartbeat but an unthrottled one. ``time.sleep``
        *honours* a sub-second request, so the harm scales smoothly rather than
        starting at zero — measured on CPython 3.13, a bare sleep loop turns at
        ~163,000/sec for ``timedelta(microseconds=1)`` and ~696/sec for one
        millisecond, each turn a ``ping-heartbeat`` that is individually valid
        and correctly authenticated, so neither end sees anything obviously
        wrong while the licensing server absorbs the traffic.

        An earlier version of this guard caught the non-positive case only, on
        the reasoning that a positive interval is what the caller asked for and
        that flooring it in Python alone would put this SDK out of step with the
        fleet. The first half does not survive the measurement above — a rule
        keyed to what the runtime refuses to honour separates
        ``timedelta(microseconds=1)`` from ``timedelta(0)``, which is a fact
        about where a number came from rather than about what it does. The
        second half no longer holds either: the floor is now the fleet-wide
        rule, landed first in tamga-js.

        The two substitutions and why they differ are on
        ``_clamped_heartbeat_interval``. Neither raises, matching
        ``for_policy``: a constructor that rejected what the policy path
        silently defaults would make the two paths disagree about one policy.
        """
        self.interval = _clamped_heartbeat_interval(
            self.interval, MACHINE_HEARTBEAT_RECOMMENDED_INTERVAL
        )

    @classmethod
    def for_policy(
        cls,
        machines: MachinesClient,
        machine_id: UUID,
        policy: PolicyResource,
        *,
        identity: InstallationIdentity | None = None,
        on_sequence_status: Callable[[str, MachineResource], None] | None = None,
        on_sequence_error: Callable[[InstallationIdentityError], None] | None = None,
    ) -> HeartbeatScheduler:
        """Build a scheduler whose interval is sized from the license's actual policy.

        The default ``interval`` on this class is sized against the server's
        600s *fallback* window, which is only correct for a policy that leaves
        ``heartbeat_duration`` unset. Under a policy asking for, say, 120s, the
        default pings roughly twice per hour into a two-minute window: the
        machine spends nearly all its time outside that window, reports
        ``DEAD``, and — where ``require_heartbeat`` is on — is eventually
        culled, with no signal the SDK could have observed beforehand.

        Read the policy first, then build the scheduler from it::

            policy = client.licenses.get_policy(license_id)
            scheduler = HeartbeatScheduler.for_policy(
                client.machines, machine.id, policy
            )
            scheduler.run_forever()

        Args:
            machines: The machines sub-client to ping through.
            machine_id: The machine to ping.
            policy: The policy governing that machine's license, from
                ``TamgaClient.licenses.get_policy``.
            identity: Carry the heartbeat sequence (see ``HeartbeatScheduler``).
            on_sequence_status: As on ``HeartbeatScheduler``.
            on_sequence_error: As on ``HeartbeatScheduler``.

        Returns:
            A scheduler whose ``interval`` is
            ``heartbeat_interval_for_policy(policy)``.
        """
        return cls(
            machines=machines,
            machine_id=machine_id,
            interval=heartbeat_interval_for_policy(policy),
            identity=identity,
            on_sequence_status=on_sequence_status,
            on_sequence_error=on_sequence_error,
        )

    def stop(self) -> None:
        """Signal ``run_forever`` to return after its current sleep completes."""
        self._stop = True

    def run_forever(self) -> None:
        """Ping on ``self.interval`` until stopped, cancelled, or the machine is gone.

        The loop stops for exactly three reasons: ``stop()`` was called, the
        caller's runtime cancelled it, or the ping raised. It never inspects
        the returned status.

        It used to ``break`` when the response reported ``DEAD``, which was
        wrong twice over. Wrong in effect: the break was permanent, nothing
        restarted the loop, so one such reading ended heartbeating for the life
        of the process even though the ping is an unconditional
        ``last_heartbeat_at = NOW()`` write that would have revived the machine
        on the very next attempt. And wrong in premise on this route: a ping
        response cannot say ``DEAD``, because the status is computed from the
        timestamp the same call just wrote. (``DEAD`` is real and readable
        elsewhere — machine checkout reports it — just never here.) The
        condition was unreachable *and* catastrophic if reached, so the rule is
        the general one rather than a narrower "don't stop on ``DEAD``": **do
        not stop on any status.**

        The row actually being gone is reported as ``404`` on the ping, not as
        a status: the resulting ``tamga.errors.NotFoundError`` propagates to
        the caller, who should re-activate via
        ``MachinesClient.activate_machine``. That is the only terminal signal.
        """
        while not self._stop:
            if self.identity is None:
                self.machines.ping_heartbeat(self.machine_id)
            else:
                self._ping_with_sequence(self.identity)
            time.sleep(self.interval.total_seconds())

    def _ping_with_sequence(self, identity: InstallationIdentity) -> None:
        try:
            answer = self.machines.ping_heartbeat_with_sequence(self.machine_id, identity)
        except InstallationIdentityError as exc:
            # Without a handler it propagates, like every other ping failure.
            if self.on_sequence_error is None:
                raise
            try:
                self.on_sequence_error(exc)
            finally:
                # Nothing was sent: keep the machine alive.
                if exc.heartbeat is None:
                    self.machines.ping_heartbeat(self.machine_id)
            if exc.heartbeat is None:
                return
            answer = exc.heartbeat
        status = answer.sequence_status
        if status is not None and status != "OK" and self.on_sequence_status is not None:
            self.on_sequence_status(status, answer.machine)


@dataclass
class ProcessHeartbeatScheduler:
    """Background-safe process heartbeat ping loop.

    Separate from ``HeartbeatScheduler`` since the interval (~10s) and
    dead-state semantics (no resurrection grace period) differ substantially
    from the machine-level window.

    Note:
        Nothing reaps process rows server-side: the 30s window exists, but no
        scheduled job acts on it, so a crashed process keeps its slot against
        the policy's process limit until the row is deleted explicitly.
        **Stopping the loop does not free the slot** — ``stop`` only ends the
        pinging. Call ``dispose`` instead, or use the scheduler as a context
        manager, to stop pinging *and* delete the row.

    Attributes:
        process_id: The process to ping.
        interval: Ping interval; defaults to
            ``PROCESS_HEARTBEAT_RECOMMENDED_INTERVAL``. Not honoured verbatim
            below one second: a non-positive value is replaced by that same
            default and a positive sub-second one is raised to
            ``MIN_HEARTBEAT_INTERVAL`` — see ``__post_init__``.
    """

    processes: ProcessesClient
    process_id: UUID
    interval: timedelta = field(default=PROCESS_HEARTBEAT_RECOMMENDED_INTERVAL)
    _stop: bool = field(default=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        """Hold ``interval`` at or above ``MIN_HEARTBEAT_INTERVAL``.

        The same guard ``HeartbeatScheduler`` applies, and needed more here: the
        process window is a hardcoded server-side 30s rather than a policy field,
        so this scheduler has no ``for_policy`` equivalent and hand construction
        is the *only* way to build one. Nothing else stood between a sub-second
        ``interval`` and a ``run_forever`` that pings roughly as fast as the loop
        turns.

        The floor is comfortable against that window: one second is thirty pings
        inside 30s, against a ping rate the scheduler's own 10s default sets at
        three. Sub-second buys nothing here at all.

        Lifts a sub-second interval to that floor rather than honouring it, and
        substitutes the default for a non-positive one, both for the reasons on
        ``HeartbeatScheduler.__post_init__`` and
        ``_clamped_heartbeat_interval``.
        """
        self.interval = _clamped_heartbeat_interval(
            self.interval, PROCESS_HEARTBEAT_RECOMMENDED_INTERVAL
        )

    def stop(self) -> None:
        """Signal ``run_forever`` to return after its current sleep completes.

        Ends the pinging only. The process row, and the slot it holds against
        the policy's ``max_processes``, survive — see ``dispose``.
        """
        self._stop = True

    def dispose(self) -> None:
        """Stop pinging **and** delete the process row, freeing its slot.

        The pair belongs together because the server will not do the second half
        for anyone: no job reaps process rows, so a process that merely stops
        pinging holds its slot against ``max_processes`` indefinitely. An
        application that creates one process per run and only ever calls
        ``stop`` accumulates rows until activation fails with
        ``TOO_MANY_PROCESSES`` — for processes that exited long ago.

        Stopping comes first, so the loop is not left pinging a row that is
        about to disappear.

        An already-deleted row (``404``) is treated as success: the outcome
        this method promises is "the row is gone", and it is. Every other error
        propagates — a ``403`` means the slot is still held and the caller needs
        to know.
        """
        self.stop()
        # Already gone is success: `dispose` promises the row does not exist,
        # not that this call is what removed it.
        with contextlib.suppress(NotFoundError):
            self.processes.delete(self.process_id)

    def __enter__(self) -> ProcessHeartbeatScheduler:
        """Return ``self``, so ``with`` guarantees the matching ``dispose``."""
        return self

    def __exit__(self, *exc_info: object) -> None:
        """Dispose on exit — including when the body raised.

        Returns ``None``, so an exception in the body is never suppressed. A
        crash is precisely when the row would otherwise be orphaned.
        """
        self.dispose()

    def run_forever(self) -> None:
        """Ping on ``self.interval`` until stopped/cancelled by the caller's runtime.

        Errors are not swallowed — a ``tamga.errors.NotFoundError`` (the
        process row was deleted) propagates to the caller.
        """
        while not self._stop:
            self.processes.ping(self.process_id)
            time.sleep(self.interval.total_seconds())


class TamgaClient:
    """Top-level façade wrapping ``httpx.Client``.

    Exposes namespaced sub-clients: ``.licenses``, ``.machines``,
    ``.components``, ``.processes``, ``.entitlements``, ``.policies``,
    ``.releases``, ``.artifacts``, ``.accounts``.

    Synchronous only — this wraps ``httpx.Client``, not ``httpx.AsyncClient``.
    Usable as a context manager, which closes the underlying HTTP client on
    exit.

    A rate-limited (``429``) request is retried automatically when it is safe
    to repeat; see ``TamgaConfig.max_retries`` and ``_is_retryable``.

    Example::

        from tamga import TamgaClient, TamgaConfig
        from tamga.transport import LicenseAuth

        config = TamgaConfig(
            account_id="018f2f3a-0000-7000-8000-000000000001",
            host="api.tamga.sh",
            default_auth=LicenseAuth(key="MY-LICENSE-KEY"),
        )
        with TamgaClient(config) as client:
            result = client.licenses.validate_by_key("MY-LICENSE-KEY")
            print(result.meta.valid, result.meta.code.value)
    """

    accounts: AccountsClient
    artifacts: ArtifactsClient
    licenses: LicensesClient
    machines: MachinesClient
    components: ComponentsClient
    processes: ProcessesClient
    entitlements: EntitlementsClient
    policies: PoliciesClient
    releases: ReleasesClient

    def __init__(
        self, config: TamgaConfig, *, transport: httpx.BaseTransport | None = None
    ) -> None:
        """Build the underlying ``httpx.Client`` and every namespaced sub-client.

        Args:
            config: Client configuration, including account ID, host, auth,
                and timeout.
            transport: Optional ``httpx`` transport override, so tests can
                inject ``httpx.MockTransport`` without reaching into private
                ``httpx.Client`` internals. ``None`` (default) uses real
                network I/O via ``httpx``'s default transport.
        """
        if config.environment is not None and not config.environment.strip():
            raise ValueError("TamgaConfig.environment must be a non-empty environment id or code")
        self.config = config
        base_url = build_base_url(config.host, config.account_id)
        self._http = httpx.Client(
            base_url=base_url, timeout=config.timeout_seconds, transport=transport
        )

        self.entitlements = EntitlementsClient(_http=self._http, _config=config)
        self.licenses = LicensesClient(
            _http=self._http, _config=config, _entitlements=self.entitlements
        )
        self.machines = MachinesClient(_http=self._http, _config=config)
        self.components = ComponentsClient(_http=self._http, _config=config)
        self.processes = ProcessesClient(_http=self._http, _config=config)
        self.policies = PoliciesClient(_http=self._http, _config=config)
        self.releases = ReleasesClient(_http=self._http, _config=config)
        self.artifacts = ArtifactsClient(_http=self._http, _config=config)
        self.accounts = AccountsClient(_http=self._http, _config=config)

    def __repr__(self) -> str:
        """Render the configuration (credentials redacted by their own ``repr``)."""
        return f"TamgaClient(config={self.config!r})"

    def health(self) -> HealthStatus:
        """``GET /v1/health`` — the server's unauthenticated liveness probe.

        The **only** route this SDK calls that lives outside
        ``/v1/accounts/{account_id}``. Every other request is built on a base
        URL with the account segment already appended, which is why this one
        assembles an absolute URL from ``tamga.transport.build_root_url``
        instead — the account segment cannot be un-appended from a client
        already constructed around it. It reuses the same ``httpx.Client``, so
        it shares the connection pool, timeout, injected transport and ``429``
        backoff.

        The response is a **bare object**, not a JSON:API document: no ``data``
        envelope, no ``type``/``id``. It is decoded directly rather than through
        the envelope parser the rest of the surface uses.

        **What this is actually for: telling a misconfiguration apart from a bad
        credential.** The route is exempt from two separate server-side gates —
        it is on the public-route allowlist, and it bypasses the ``Host``-header
        allowlist. So if every other call is failing with ``403`` and "The Host
        header does not match any configured host" while this one succeeds, the
        problem is the server's ``TAMGA_ALLOWED_HOSTS`` configuration, not the
        caller's token. If this one fails too, the server is unreachable and no
        credential would have helped.

        The configured credential is sent anyway, for consistency with this
        SDK's "always send auth" rule; the route ignores it either way.

        Returns:
            The server's status, its own build version, and its uptime.

        Raises:
            tamga.errors.TamgaError: On any non-2xx response.
        """
        url = f"{build_root_url(self.config.host)}/v1/health"
        response = _send_raw_response(self._http, self.config, "GET", url)
        if response.status_code >= 400:
            raise parse_error_envelope(
                response.status_code,
                response.content,
                retry_after=parse_retry_after(response),
            )
        body = json.loads(response.content) if response.content else {}
        return HealthStatus(
            status=body.get("status", ""),
            version=body.get("version", ""),
            uptime_seconds=int(body.get("uptime_secs", 0)),
        )

    def detect_fingerprint(
        self,
        *,
        account_id: str | UUID | None = None,
        sources: Sequence[Source | str] | None = None,
        allow_os_install_ids: bool = False,
    ) -> HardwareFingerprint:
        """Detect this machine's hardware fingerprint, namespaced by the account UUID.

        Takes the namespace from ``TamgaConfig.account_id``. If that is a slug
        rather than a UUID, pass the UUID as ``account_id``: a slug is refused
        (``InvalidNamespaceError``) because one app using the slug and another the
        UUID would split one machine into two seats.

        Blocking, a few milliseconds, no network: run it with ``asyncio.to_thread``
        in async code. Pass the result to ``client.machines.activate_machine``.

        Raises:
            tamga.fingerprint.InvalidNamespaceError: The namespace is not a UUID.
            tamga.fingerprint.InvalidOptionsError: The ``sources`` pin is invalid.
            tamga.fingerprint.NoUsableSourceError: No source gave a usable value.
        """
        return detect(
            self.config.account_id if account_id is None else account_id,
            sources=sources,
            allow_os_install_ids=allow_os_install_ids,
        )

    def close(self) -> None:
        """Close the underlying ``httpx.Client``."""
        self._http.close()

    def __enter__(self) -> TamgaClient:
        """Return ``self`` for use as a context manager."""
        return self

    def __exit__(self, *exc_info: object) -> None:
        """Close the underlying ``httpx.Client`` on context-manager exit."""
        self.close()
