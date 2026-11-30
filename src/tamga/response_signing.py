r"""Signed validation responses: an RFC 9421 subset, Ed25519 only (contract A5).

Without this, anything between the SDK and the server — a rogue host, a
TLS-intercepting proxy, an edited ``hosts`` file — can answer ``valid: true`` to
every validation. With ``TamgaConfig.response_signing`` set, the three
validation endpoints (``validate-key``, ``validate`` by id, quick-validate) are
asked to sign their reply, and the SDK refuses any reply that does not verify.

**Wire form** the server emits, byte for byte::

    Content-Digest: sha-256=:<std-base64(SHA-256(body))>:
    Signature-Input: sig1=("@status" "content-digest" "@method";req "@path";req);
        created=<unix>;keyid="<kid>";alg="ed25519";nonce="<nonce>"   (one line on the wire)
    Signature: sig1=:<std-base64(64-byte signature)>:

The signature is over five lines joined by ``\n`` (no trailing newline):
``"@status"``, ``"content-digest"``, ``"@method";req``, ``"@path";req`` and
``"@signature-params"`` (everything after ``sig1=`` in ``Signature-Input``).

**Verification order** — any failure is
:class:`~tamga.errors.ResponseSignatureInvalidError`, and the response is never
returned: strict header shape; the nonce is the one this request sent; the body's
digest matches; the signed path is the requested path (cut at its first
``/v1/``, so a reverse proxy that prefixes a path still matches); the signature
verifies under the key set (the key named by ``keyid`` is tried first, then the
others); and ``|created - meta.ts| <= 60`` s. The local clock is never used —
both values are signed (``meta.ts`` through the digest).

**Trust anchor.** The key set must be compiled into your build. A set fetched
from ``/signing-keys`` at runtime defeats the point: whoever can answer your
validation requests can answer that one too.

**Only successful (2xx) validation replies are checked.** An error reply is not
a verdict — it raises its own :class:`~tamga.errors.TamgaError` and nothing acts
on it — so a missing signature there must not mask the real error.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import secrets
from collections.abc import Callable
from dataclasses import dataclass

import httpx

from tamga.checkout.key_set import SigningKeySet
from tamga.checkout.license_file import parse_rfc3339_to_unix
from tamga.crypto.ed25519 import verify as ed25519_verify
from tamga.errors import ResponseSignatureInvalidError, ResponseSignatureMissingError

NONCE_BYTES = 24
"""CSPRNG bytes per nonce; base64url without padding makes 32 characters."""

CREATED_TOLERANCE_SECONDS = 60
"""Largest accepted ``|created - meta.ts|``."""

_ACCEPT_HEADER = "Tamga-Accept-Signature"
_SIGNATURE_INPUT = re.compile(
    r'sig1=\("@status" "content-digest" "@method";req "@path";req\)'
    r';created=(\d{1,12});keyid="([0-9a-f]{16})";alg="ed25519";nonce="([A-Za-z0-9_-]{16,64})"'
)
_SIGNATURE = re.compile(r"sig1=:([A-Za-z0-9+/]{86}==):")
_VALIDATION_SUFFIXES = ("/actions/validate", "/actions/validate-key")


def new_nonce() -> str:
    """A fresh request nonce: 24 CSPRNG bytes as unpadded base64url (32 characters)."""
    return base64.urlsafe_b64encode(secrets.token_bytes(NONCE_BYTES)).rstrip(b"=").decode("ascii")


@dataclass(frozen=True)
class ResponseSigning:
    """Opt-in signed-response verification for the validation endpoints.

    Attributes:
        key_set: The keys a reply may be signed by — compiled into your build.
            See the module docstring on the trust anchor.
        require: ``True`` refuses an unsigned reply
            (:class:`~tamga.errors.ResponseSignatureMissingError`), which is what
            defeats an attacker who simply strips the headers. ``False`` lets an
            unsigned reply through unverified (a server that predates signing),
            while still refusing one that is signed *wrongly*.
        nonce_factory: Supplies each request's nonce. ``None`` uses
            :func:`new_nonce`; inject a fixed one only in tests.
    """

    key_set: SigningKeySet
    require: bool = False
    nonce_factory: Callable[[], str] | None = None

    def next_nonce(self) -> str:
        """The nonce for one request."""
        return (self.nonce_factory or new_nonce)()


def is_validation_path(path: str) -> bool:
    """Whether a request path (relative to the account base URL) is a validation endpoint."""
    return path.endswith(_VALIDATION_SUFFIXES)


def accept_header_value(nonce: str) -> str:
    """The ``Tamga-Accept-Signature`` header value for ``nonce``."""
    return f'algorithm="ed25519"; nonce="{nonce}"'


def accept_header_name() -> str:
    """The request header that asks the server to sign its reply."""
    return _ACCEPT_HEADER


def _invalid(response: httpx.Response, step: str) -> ResponseSignatureInvalidError:
    return ResponseSignatureInvalidError(
        status=response.status_code,
        code="RESPONSE_SIGNATURE_INVALID",
        detail=f"the validation response failed signature verification ({step})",
    )


def _requested_path(response: httpx.Response) -> str | None:
    raw = response.request.url.raw_path.split(b"?", 1)[0].decode("ascii", errors="replace")
    index = raw.find("/v1/")
    return raw[index:] if index >= 0 else None


def _body_timestamp(body: object) -> int | None:
    """``meta.ts`` — or the top-level ``ts`` of quick-validate's flat body — as Unix seconds."""
    if not isinstance(body, dict):
        return None
    meta = body.get("meta")
    ts = meta.get("ts") if isinstance(meta, dict) else body.get("ts")
    if isinstance(ts, bool):
        return None
    if isinstance(ts, int):
        return ts
    if isinstance(ts, str):
        try:
            return parse_rfc3339_to_unix(ts)
        except ValueError:
            return None
    return None


def verify_response(response: httpx.Response, signing: ResponseSigning, nonce: str) -> None:
    """Verify a signed validation reply, or raise.

    Args:
        response: The reply, with ``response.request`` set (as ``httpx`` does).
        signing: The caller's configuration.
        nonce: The nonce this request sent.

    Raises:
        ResponseSignatureMissingError: No signature header at all and ``require``.
        ResponseSignatureInvalidError: Any verification step failed.
    """
    signature_input = response.headers.get("Signature-Input")
    signature = response.headers.get("Signature")
    digest = response.headers.get("Content-Digest")

    if signature_input is None and signature is None and digest is None:
        if signing.require:
            raise ResponseSignatureMissingError(
                status=response.status_code,
                code="RESPONSE_SIGNATURE_MISSING",
                detail="the validation response carried no signature and signing is required",
            )
        return
    if signature_input is None or signature is None or digest is None:
        raise _invalid(response, "incomplete signature headers")

    # 1. Strict shape.
    input_match = _SIGNATURE_INPUT.fullmatch(signature_input)
    signature_match = _SIGNATURE.fullmatch(signature)
    if input_match is None:
        raise _invalid(response, "Signature-Input shape")
    if signature_match is None:
        raise _invalid(response, "Signature shape")
    created = int(input_match.group(1))
    key_id = input_match.group(2)
    signed_nonce = input_match.group(3)

    # 2. The nonce is this request's.
    if signed_nonce != nonce:
        raise _invalid(response, "nonce")

    # 3. The digest covers the body we hold.
    expected_digest = (
        "sha-256=:" + base64.b64encode(hashlib.sha256(response.content).digest()).decode() + ":"
    )
    if digest != expected_digest:
        raise _invalid(response, "content digest")

    # 4/5. Rebuild the signature base from what *we* know, then verify it.
    path = _requested_path(response)
    if path is None:
        raise _invalid(response, "requested path")
    base = "\n".join(
        [
            f'"@status": {response.status_code}',
            f'"content-digest": {digest}',
            f'"@method";req: {response.request.method.upper()}',
            f'"@path";req: {path}',
            f'"@signature-params": {signature_input[len("sig1=") :]}',
        ]
    )
    try:
        signature_bytes = base64.b64decode(signature_match.group(1), validate=True)
    except (binascii.Error, ValueError):
        raise _invalid(response, "Signature encoding") from None
    candidates = signing.key_set.usable_keys
    ordered = sorted(candidates, key=lambda key: key_id not in (key.kid, key.computed_kid))
    message = base.encode("utf-8")
    verified = False
    for key in ordered:
        public_key = key.public_key_bytes
        if public_key is not None and ed25519_verify(public_key, message, signature_bytes):
            verified = True
            break
    if not verified:
        raise _invalid(response, "signature")

    # 6. The signed `created` is close to the signed `meta.ts`.
    try:
        body = json.loads(response.content)
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise _invalid(response, "body is not JSON") from None
    ts = _body_timestamp(body)
    if ts is None or abs(created - ts) > CREATED_TOLERANCE_SECONDS:
        raise _invalid(response, "created is not close to meta.ts")
