"""Minimal valid payloads for the artefacts the builders sign (see :mod:`tamga.testing`)."""

from __future__ import annotations

import enum
import json
import secrets
import time
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from typing import Any

from tamga.testing._key import MlDsaTestKey

DEFAULT_ACCOUNT_ID = "018f2f3a-0000-7000-8000-0000000000a1"
DEFAULT_LICENSE_ID = "018f2f3a-0000-7000-8000-0000000000b1"
DEFAULT_POLICY_ID = "018f2f3a-0000-7000-8000-0000000000c1"
DEFAULT_PRODUCT_ID = "018f2f3a-0000-7000-8000-0000000000d1"
DEFAULT_MACHINE_ID = "018f2f3a-0000-7000-8000-0000000000e1"
DEFAULT_LICENSE_KEY = "TEST-LICENSE-KEY-0000-1111-2222-3333"
DEFAULT_FINGERPRINT = "test-fingerprint-0001"
DEFAULT_TTL_SECONDS = 3600
_DEFAULT_LICENSE_VALIDITY_SECONDS = 365 * 24 * 3600
_FALLBACK_KID = "0000000000000000"

PayloadLike = Mapping[str, Any] | bytes | str
"""A payload as a JSON object, or raw JSON text/bytes that is signed exactly as given."""


class _Default(enum.Enum):
    """Marks "not passed", so ``None`` can still mean "absent" (a perpetual licence)."""

    VALUE = enum.auto()


DEFAULT = _Default.VALUE


def rfc3339(unix_seconds: int) -> str:
    """Unix seconds as the server's RFC 3339 form: millisecond precision, ``Z`` offset."""
    moment = datetime.fromtimestamp(unix_seconds, tz=timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def payload_bytes(payload: PayloadLike) -> bytes:
    """The bytes to sign: raw input verbatim, a mapping as compact UTF-8 JSON."""
    if isinstance(payload, bytes):
        return payload
    if isinstance(payload, str):
        return payload.encode("utf-8")
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _expiry_text(expiry: str | datetime | None | _Default, iat: int) -> str | None:
    if isinstance(expiry, _Default):
        return rfc3339(iat + _DEFAULT_LICENSE_VALIDITY_SECONDS)
    if isinstance(expiry, datetime):
        if expiry.tzinfo is None:
            raise ValueError("expiry must be timezone-aware")
        return rfc3339(int(expiry.timestamp()))
    return expiry


def _claims(
    key: MlDsaTestKey | None,
    *,
    iat: int,
    ttl: int | None,
    exp: int | None,
    jti: str | None,
    kid: str | None,
) -> dict[str, Any]:
    claims: dict[str, Any] = {
        "iat": iat,
        "jti": jti if jti is not None else secrets.token_hex(16),
        "kid": kid if kid is not None else (key.kid if key is not None else _FALLBACK_KID),
    }
    expires = exp if exp is not None else (iat + ttl if ttl is not None else None)
    if expires is not None:
        claims["exp"] = expires
    return claims


def license_payload(
    key: MlDsaTestKey | None = None,
    *,
    license_id: str = DEFAULT_LICENSE_ID,
    product_id: str = DEFAULT_PRODUCT_ID,
    policy_id: str = DEFAULT_POLICY_ID,
    license_key: str = DEFAULT_LICENSE_KEY,
    expiry: str | datetime | None | _Default = DEFAULT,
    suspended: bool = False,
    entitlements: Iterable[str] = (),
    attributes: Mapping[str, Any] | None = None,
    iat: int | None = None,
    ttl: int | None = DEFAULT_TTL_SECONDS,
    exp: int | None = None,
    jti: str | None = None,
    kid: str | None = None,
) -> dict[str, Any]:
    """A minimal valid licence-file payload, every field overridable.

    The shape is the one the server signs: ``{"data": {...}, "meta": {...}}``.

    Args:
        key: The key that will sign it; supplies the ``kid`` claim.
        license_id: The licence's resource id.
        product_id: The licence's product.
        policy_id: The licence's policy.
        license_key: The licence key stored in the file (and the secret an encrypted
            file is derived from).
        expiry: The licence's own expiry (RFC 3339 text or an aware ``datetime``).
            Defaults to one year after ``iat``; ``None`` is a perpetual licence.
        suspended: Whether the licence is suspended.
        entitlements: Entitlement codes the licence carries.
        attributes: Extra or replacement ``data.attributes`` members, applied last.
        iat: Issued-at, Unix seconds. Defaults to now.
        ttl: Seconds the *file* stays valid after ``iat`` (the ``exp`` claim).
            ``None`` omits ``exp``: a file that never expires.
        exp: An explicit ``exp`` claim; wins over ``ttl``.
        jti: The unique checkout id. Defaults to a random one.
        kid: The ``kid`` claim. Defaults to ``key.kid``.

    Returns:
        A new payload mapping.
    """
    issued = iat if iat is not None else int(time.time())
    stamp = rfc3339(issued)
    attrs: dict[str, Any] = {
        "policy_id": policy_id,
        "product_id": product_id,
        "owner_id": None,
        "group_id": None,
        "environment_id": None,
        "name": "test-licence",
        "key": license_key,
        "status": "ACTIVE",
        "expiry": _expiry_text(expiry, issued),
        "suspended": suspended,
        "protected": False,
        "scheme": None,
        "encrypted": False,
        "strict": False,
        "floating": False,
        "max_machines": 5,
        "max_users": None,
        "max_cores": None,
        "max_memory": None,
        "max_disk": None,
        "max_processes": None,
        "entitlements": list(entitlements),
        "metadata": {},
        "created": stamp,
        "updated": stamp,
    }
    attrs.update(attributes or {})
    return {
        "data": {"type": "licenses", "id": license_id, "attributes": attrs},
        "meta": _claims(key, iat=issued, ttl=ttl, exp=exp, jti=jti, kid=kid),
    }


def machine_payload(
    key: MlDsaTestKey | None = None,
    *,
    machine_id: str = DEFAULT_MACHINE_ID,
    license_id: str = DEFAULT_LICENSE_ID,
    policy_id: str = DEFAULT_POLICY_ID,
    fingerprint: str = DEFAULT_FINGERPRINT,
    attributes: Mapping[str, Any] | None = None,
    iat: int | None = None,
    ttl: int | None = DEFAULT_TTL_SECONDS,
    exp: int | None = None,
    jti: str | None = None,
    kid: str | None = None,
) -> dict[str, Any]:
    """A minimal valid machine-file payload, every field overridable.

    Args:
        key: The key that will sign it; supplies the ``kid`` claim.
        machine_id: The machine's resource id.
        license_id: The licence the machine belongs to.
        policy_id: The licence's policy.
        fingerprint: The machine fingerprint (the secret an encrypted file is bound to).
        attributes: Extra or replacement ``data.attributes`` members, applied last.
        iat: Issued-at, Unix seconds. Defaults to now.
        ttl: Seconds the file stays valid after ``iat``; ``None`` omits ``exp``.
        exp: An explicit ``exp`` claim; wins over ``ttl``.
        jti: The unique checkout id. Defaults to a random one.
        kid: The ``kid`` claim. Defaults to ``key.kid``.

    Returns:
        A new payload mapping.
    """
    issued = iat if iat is not None else int(time.time())
    stamp = rfc3339(issued)
    attrs: dict[str, Any] = {
        "license_id": license_id,
        "policy_id": policy_id,
        "owner_id": None,
        "group_id": None,
        "environment_id": None,
        "fingerprint": fingerprint,
        "cores": None,
        "memory": None,
        "disk": None,
        "ip": None,
        "hostname": None,
        "platform": None,
        "name": "test-machine",
        "heartbeat_status": "NOT_STARTED",
        "last_heartbeat_at": None,
        "next_heartbeat_at": None,
        "last_check_out_at": stamp,
        "fingerprint_scheme": "custom",
        "fingerprint_source": None,
        "fingerprint_strength": "CUSTOM",
        "fingerprint_below_minimum": False,
        "metadata": {},
        "created": stamp,
        "updated": stamp,
    }
    attrs.update(attributes or {})
    return {
        "data": {"type": "machines", "id": machine_id, "attributes": attrs},
        "meta": _claims(key, iat=issued, ttl=ttl, exp=exp, jti=jti, kid=kid),
    }


def offline_proof_payload(
    key: MlDsaTestKey | None = None,
    *,
    account_id: str = DEFAULT_ACCOUNT_ID,
    license_id: str = DEFAULT_LICENSE_ID,
    product_id: str = DEFAULT_PRODUCT_ID,
    policy_id: str = DEFAULT_POLICY_ID,
    machine_id: str = DEFAULT_MACHINE_ID,
    fingerprint: str = DEFAULT_FINGERPRINT,
    dataset: Any = None,
    status: str = "ACTIVE",
    expiry: str | datetime | None | _Default = DEFAULT,
    suspended: bool = False,
    iat: int | None = None,
    kid: str | None = None,
) -> dict[str, Any]:
    """A minimal valid offline-proof v3 payload, every field overridable.

    Keys appear in the server's wire order (``v``, ``iat``, ``kid``, ``account``,
    ``license``, ``machine``, ``dataset``).

    Args:
        key: The key that will sign it; supplies the ``kid``.
        account_id: The account the proof is for.
        license_id: The signed licence id.
        product_id: The signed licence's product.
        policy_id: The signed licence's policy.
        machine_id: The machine the proof is for.
        fingerprint: The fingerprint the proof is bound to.
        dataset: The caller's dataset (a verifier nonce, for example).
        status: The signed licence status.
        expiry: The signed licence expiry; defaults to one year after ``iat``,
            ``None`` means perpetual.
        suspended: Whether the signed licence is suspended.
        iat: Issued-at, Unix seconds. Defaults to now.
        kid: The ``kid``. Defaults to ``key.kid``.

    Returns:
        A new payload mapping.
    """
    issued = iat if iat is not None else int(time.time())
    return {
        "v": 3,
        "iat": issued,
        "kid": kid if kid is not None else (key.kid if key is not None else _FALLBACK_KID),
        "account": {"id": account_id},
        "license": {
            "id": license_id,
            "policy_id": policy_id,
            "product_id": product_id,
            "status": status,
            "expiry": _expiry_text(expiry, issued),
            "suspended": suspended,
        },
        "machine": {"id": machine_id, "fingerprint": fingerprint},
        "dataset": dataset,
    }


def validation_response_body(
    *,
    valid: bool = True,
    code: str = "VALID",
    detail: str = "is valid",
    ts: int | None = None,
    data: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """A minimal validation reply body (what an endpoint sends before it is signed).

    Args:
        valid: ``meta.valid``.
        code: ``meta.code``.
        detail: ``meta.detail``.
        ts: ``meta.ts`` as Unix seconds. Defaults to now.
        data: An optional JSON:API ``data`` member.

    Returns:
        A new body mapping.
    """
    stamp = rfc3339(ts if ts is not None else int(time.time()))
    body: dict[str, Any] = {} if data is None else {"data": dict(data)}
    body["meta"] = {"ts": stamp, "valid": valid, "detail": detail, "code": code}
    return body
