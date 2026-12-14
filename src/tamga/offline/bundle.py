"""The offline bundle (``.tamga``): a signed envelope around an encrypted ``.lic`` and ``.mach``.

The envelope is ``{enc, sig, alg}`` like a ``.lic``, but signed under its own FIPS 204
context (``tamga/offline-bundle/v1``) so a licence file, machine file or offline proof can
never be replayed as a bundle. The signature covers the base64 **string** ``enc`` and is
checked against the compiled-in key set before a byte of ``enc`` is decoded.

Every failure up to and including the signature check, and every structural failure after
it, is the one :class:`~tamga.offline.errors.OfflineBundleInvalid` with one fixed message:
nothing about an unauthenticated file (its size, armour, ``alg``, encoding or signing key)
can be probed. Members this SDK does not know are ignored in the envelope and in the
payload: the signature covers ``enc``, so a newer server may add one without breaking a
deployed application.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from tamga._strict_json import loads_strict
from tamga.checkout.key_set import SigningKeySet
from tamga.crypto.ml_dsa import OFFLINE_BUNDLE_CONTEXT, verify
from tamga.models.signing_key import ACTIVE_STATUS
from tamga.offline.errors import OfflineBundleInvalid
from tamga.offline.request import RequestKind

PEM_HEADER = "-----BEGIN TAMGA OFFLINE BUNDLE-----"
PEM_FOOTER = "-----END TAMGA OFFLINE BUNDLE-----"
ALG = "base64+ml-dsa-87"
MAX_BUNDLE_CHARS = 1024 * 1024
"""A bundle is about 25-30 KB; anything near this is not one."""

_PEM_COLUMNS = 64
_RESOURCE_TYPE = "offline-bundles"
_ASCII_WHITESPACE = " \t\n\x0c\r"
_WHITESPACE_TABLE = {ord(char): None for char in _ASCII_WHITESPACE}
_DIGEST = re.compile(r"[0-9a-f]{64}")
_NONCE = re.compile(r"[A-Za-z0-9_-]{43}")


@dataclass(frozen=True)
class BundleInfo:
    """What a verified bundle says about itself.

    Attributes:
        kind: ``activate`` or ``renew``.
        jti: The bundle's unique id.
        iat: When the server issued it, Unix seconds.
        exp: When its files expire, Unix seconds; ``None`` for files that never do.
        kid: The ``kid`` the server says signed it. Informational: the signature was
            checked against every key of the set, never against a key chosen by this.
        license_id: The licence the bundle is for.
        machine_id: The machine the bundle is for.
        request_nonce: The request nonce it answers, verbatim.
        request_digest: Lower-case hex SHA-256 of the request text it answers.
    """

    kind: RequestKind
    jti: str
    iat: int
    exp: int | None
    kid: str
    license_id: str
    machine_id: str
    request_nonce: str
    request_digest: str


@dataclass(frozen=True)
class OpenedBundle:
    """A bundle whose signature verified and whose payload has the required shape."""

    info: BundleInfo
    account_id: str
    product_id: str
    fingerprint: str
    license_file: str
    machine_file: str
    canonical: str = field(repr=False)
    """The bundle re-armoured from the signed ``enc`` and ``sig`` alone (A29): no padding,
    no unknown envelope members, 64-column lines. This, not the imported text, is what is
    stored."""


def open_bundle(text: object, keys: SigningKeySet, *, live_keys_only: bool) -> OpenedBundle:
    """Steps 1 to 3 of the import order: envelope, signature, then payload shape.

    Args:
        text: The ``.tamga`` text.
        keys: The compiled-in key set.
        live_keys_only: ``True`` for an import (only keys whose status is ``active`` may
            vouch for a fresh bundle), ``False`` for a bundle already installed (any key
            of the set, so a rotation shipped in a later release cannot brick it).

    Returns:
        The bundle's claims and its two files, still encrypted.

    Raises:
        OfflineBundleInvalid: For every failure, with one fixed message.
        tamga.crypto.ml_dsa.UnsupportedBackendError: If the installed ``cryptography``
            cannot verify ML-DSA-87 at all (an installation problem, not a verdict).
    """
    enc, signature = _parse_envelope(text)
    _verify_signature(enc, signature, keys, live_keys_only)
    return _shape(_decode_payload(enc), _canonical_text(enc, signature))


def _canonical_text(enc: str, signature: bytes) -> str:
    envelope = json.dumps(
        {"enc": enc, "sig": base64.b64encode(signature).decode("ascii"), "alg": ALG},
        separators=(",", ":"),
    )
    body = base64.b64encode(envelope.encode("utf-8")).decode("ascii")
    lines = [body[i : i + _PEM_COLUMNS] for i in range(0, len(body), _PEM_COLUMNS)]
    return "\n".join([PEM_HEADER, *lines, PEM_FOOTER])


def _parse_envelope(text: object) -> tuple[str, bytes]:
    if not isinstance(text, str) or len(text) > MAX_BUNDLE_CHARS:
        raise OfflineBundleInvalid
    trimmed = text.strip(_ASCII_WHITESPACE)
    if not (trimmed.startswith(PEM_HEADER) and trimmed.endswith(PEM_FOOTER)):
        raise OfflineBundleInvalid
    # Any wrapping is accepted: 64 columns, or one line like a `.lic`.
    body = trimmed[len(PEM_HEADER) : len(trimmed) - len(PEM_FOOTER)].translate(_WHITESPACE_TABLE)
    envelope = _json_object(_b64(body))
    enc, signature, alg = envelope.get("enc"), envelope.get("sig"), envelope.get("alg")
    if not (isinstance(enc, str) and isinstance(signature, str) and alg == ALG):
        raise OfflineBundleInvalid
    return enc, _canonical_b64(signature)


def _b64(value: str) -> bytes:
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise OfflineBundleInvalid from exc


def _canonical_b64(value: str) -> bytes:
    """Decode ``value``, refusing any spelling the encoder would not have produced (A33).

    Padding bits that are not zero decode to the same bytes as the canonical text, so they
    would let a bundle carry a different string for the same signature and sealed record.
    """
    raw = _b64(value)
    if base64.b64encode(raw).decode("ascii") != value:
        raise OfflineBundleInvalid
    return raw


def _json_object(raw: bytes) -> dict[str, Any]:
    try:
        loaded = loads_strict(raw)
    except (ValueError, RecursionError) as exc:
        raise OfflineBundleInvalid from exc
    if not isinstance(loaded, dict):
        raise OfflineBundleInvalid
    return loaded


def _verify_signature(enc: str, signature: bytes, keys: SigningKeySet, live_only: bool) -> None:
    try:
        message = enc.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise OfflineBundleInvalid from exc
    for key in keys.usable_keys:
        if live_only and key.status != ACTIVE_STATUS:
            continue
        public_key = key.public_key_bytes
        if public_key is not None and verify(
            public_key, message, signature, context=OFFLINE_BUNDLE_CONTEXT
        ):
            return
    raise OfflineBundleInvalid


def _decode_payload(enc: str) -> dict[str, Any]:
    """Decode ``enc``. Called only once a trusted key vouched for its bytes."""
    return _json_object(_canonical_b64(enc))


def _mapping(parent: Mapping[str, Any], key: str) -> Mapping[str, Any]:
    value = parent.get(key)
    if not isinstance(value, dict):
        raise OfflineBundleInvalid
    return value


def _text(parent: Mapping[str, Any], key: str) -> str:
    value = parent.get(key)
    if not isinstance(value, str) or not value:
        raise OfflineBundleInvalid
    return value


def _int(parent: Mapping[str, Any], key: str, *, optional: bool = False) -> int | None:
    """A JSON integer member (never a bool or float); ``None`` when optional and absent or null."""
    value = parent.get(key)
    if value is None and optional:
        return None
    if not isinstance(value, int) or isinstance(value, bool):
        raise OfflineBundleInvalid
    return value


def _shape(payload: Mapping[str, Any], canonical: str) -> OpenedBundle:
    data, meta = _mapping(payload, "data"), _mapping(payload, "meta")
    attributes = _mapping(data, "attributes")
    jti = _text(meta, "jti")
    if data.get("type") != _RESOURCE_TYPE or data.get("id") != jti:
        raise OfflineBundleInvalid
    try:
        kind = RequestKind(attributes.get("kind"))
    except ValueError as exc:
        raise OfflineBundleInvalid from exc
    if kind is RequestKind.DEACTIVATE:
        raise OfflineBundleInvalid
    iat, exp = _int(meta, "iat"), _int(meta, "exp", optional=True)
    if iat is None or iat < 0 or (exp is not None and exp <= iat):
        raise OfflineBundleInvalid
    nonce, digest = _text(attributes, "request_nonce"), _text(attributes, "request_digest")
    if _NONCE.fullmatch(nonce) is None or not _canonical_nonce(nonce):
        raise OfflineBundleInvalid
    if _DIGEST.fullmatch(digest) is None:
        raise OfflineBundleInvalid
    return OpenedBundle(
        info=BundleInfo(
            kind=kind,
            jti=jti,
            iat=iat,
            exp=exp,
            kid=_text(meta, "kid"),
            license_id=_text(attributes, "license_id"),
            machine_id=_text(attributes, "machine_id"),
            request_nonce=nonce,
            request_digest=digest,
        ),
        account_id=_text(attributes, "account_id"),
        product_id=_text(attributes, "product_id"),
        fingerprint=_text(attributes, "fingerprint"),
        license_file=_text(attributes, "license_file"),
        machine_file=_text(attributes, "machine_file"),
        canonical=canonical,
    )


def _canonical_nonce(nonce: str) -> bool:
    raw = base64.urlsafe_b64decode(nonce + "=")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") == nonce
