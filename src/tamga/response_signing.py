r"""Signed validation responses: an RFC 9421 subset, Ed25519 only (contract A5).

Without this, anything between the SDK and the server — a rogue host, a
TLS-intercepting proxy, an edited ``hosts`` file — can answer ``valid: true`` to
every validation. With ``TamgaConfig.response_signing`` set, the three
validation endpoints (``validate-key``, ``validate`` by id, quick-validate) are
asked to sign their reply, and the SDK refuses any reply that does not verify.

**Wire form** the server emits. The reply to a request that **had a body** (POST
``validate-key``, POST ``validate``) is the 5-component form::

    Content-Digest: sha-256=:<std-base64(SHA-256(response body))>:
    Signature-Input: sig1=("@status" "content-digest" "@method";req "@path";req
        "content-digest";req);created=<unix>;keyid="<kid>";alg="ed25519";nonce="<nonce>"
    Signature: sig1=:<std-base64(64-byte signature)>:

(``Signature-Input`` is one line on the wire.) The reply to a request **without**
a body (GET quick-validate) is the 4-component form: the same without the final
``"content-digest";req``. The signature is over lines joined by ``\n`` (no
trailing newline): ``"@status"``, ``"content-digest"``, ``"@method";req``,
``"@path";req``, then — 5-component form only — ``"content-digest";req``, and
finally ``"@signature-params"`` (everything after ``sig1=`` in
``Signature-Input``).

**Request-body binding.** ``"content-digest";req`` is the digest of the request
body *exactly as sent*. It never appears in a response header and is **never
read from the response**: the SDK serialises the body once, hashes those bytes
and sends the same bytes, so the signature covers the request the server
received. Without it a hostile relay could strip ``scope.fingerprint`` /
``entitlements`` / ``user`` / ``environment`` and forward the server's signed
VALID of the unscoped call. Request bodies are never compressed.

**Verification order** — any failure is
:class:`~tamga.errors.ResponseSignatureInvalidError`, and the response is never
returned: the form (5-component iff a body was sent, 4-component iff none was; a
4-component reply to a request with a body is a downgrade and fails) and the
strict header shape; the nonce is the one this request sent; the response body's
digest matches; the signature base is rebuilt from the SDK's own request (method,
path cut at its first ``/v1/``, recomputed request digest) and the signature
verifies under the key set (the key named by ``keyid`` is tried first, then the
others); and ``|created - ts| <= 60`` s where ``ts`` is ``meta.ts``, or the
top-level ``ts`` of quick-validate's flat reply. The local clock is never used.

**Trust anchor.** The key set must be compiled into your build. A set fetched
from ``/signing-keys`` at runtime defeats the point: whoever can answer your
validation requests can answer that one too.

**``require`` applies to 2xx replies only.** The server guarantees a signature
only on 2xx replies of these three endpoints, and an error reply is not a verdict
— it raises its own :class:`~tamga.errors.TamgaError`. A non-2xx reply that *does*
carry signature headers is still verified.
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
_PARAMS_TAIL = (
    r';created=(\d{1,12});keyid="([0-9a-f]{16})";alg="ed25519";nonce="([A-Za-z0-9_-]{16,64})"'
)
_SIGNATURE_INPUT_4 = re.compile(
    r'sig1=\("@status" "content-digest" "@method";req "@path";req\)' + _PARAMS_TAIL
)
_SIGNATURE_INPUT_5 = re.compile(
    r'sig1=\("@status" "content-digest" "@method";req "@path";req "content-digest";req\)'
    + _PARAMS_TAIL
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
    """``meta.ts`` — or the top-level ``ts`` of quick-validate's flat body — as Unix seconds.

    Both are RFC 3339 strings on the wire; anything else (a number, a bool) is not a
    timestamp this SDK will vouch for, so it yields ``None`` and the reply is refused.
    """
    if not isinstance(body, dict):
        return None
    meta = body.get("meta")
    ts = meta.get("ts") if isinstance(meta, dict) else body.get("ts")
    if not isinstance(ts, str):
        return None
    try:
        return parse_rfc3339_to_unix(ts)
    except ValueError:
        return None


def request_digest(body: bytes) -> str:
    """``sha-256=:<std-base64>:`` over the exact request body bytes."""
    return "sha-256=:" + base64.b64encode(hashlib.sha256(body).digest()).decode("ascii") + ":"


def verify_response(
    response: httpx.Response,
    signing: ResponseSigning,
    nonce: str,
    request_body: bytes | None,
) -> None:
    """Verify a signed validation reply, or raise.

    Args:
        response: The reply, with ``response.request`` set (as ``httpx`` does).
        signing: The caller's configuration.
        nonce: The nonce this request sent.
        request_body: The exact bytes this request sent as its body, or ``None``
            / empty when it had none. Chooses the expected form and feeds the
            ``"content-digest";req`` line; never read from the response.

    Raises:
        ResponseSignatureMissingError: No signature header at all, ``require`` is
            set and the reply is a 2xx.
        ResponseSignatureInvalidError: Any verification step failed.
    """
    success = 200 <= response.status_code < 300
    signature_input = response.headers.get("Signature-Input")
    signature = response.headers.get("Signature")
    digest = response.headers.get("Content-Digest")

    if signature_input is None and signature is None and digest is None:
        if signing.require and success:
            raise ResponseSignatureMissingError(
                status=response.status_code,
                code="RESPONSE_SIGNATURE_MISSING",
                detail="the validation response carried no signature and signing is required",
            )
        return
    if signature_input is None or signature is None or digest is None:
        raise _invalid(response, "incomplete signature headers")

    # The server never content-codes a signed reply, and the digest covers the bytes on the
    # wire. httpx would transparently decode a gzip/deflate body, so the bytes hashed would
    # not be the bytes signed: a coded reply cannot be authentic.
    coding = response.headers.get("Content-Encoding")
    if coding is not None and coding.strip().lower() not in ("", "identity"):
        raise _invalid(response, "content-coding on a signed reply")

    # 1. Form, chosen by what we sent — never by what the reply claims.
    pattern = _SIGNATURE_INPUT_5 if request_body else _SIGNATURE_INPUT_4
    input_match = pattern.fullmatch(signature_input)
    if input_match is None:
        raise _invalid(response, "Signature-Input form")
    signature_match = _SIGNATURE.fullmatch(signature)
    if signature_match is None:
        raise _invalid(response, "Signature shape")
    created = int(input_match.group(1))
    key_id = input_match.group(2)

    # 2. The nonce is this request's.
    if input_match.group(3) != nonce:
        raise _invalid(response, "nonce")

    # 3. The response digest covers the body we hold.
    if digest != request_digest(response.content):
        raise _invalid(response, "content digest")

    # 4. Rebuild the signature base from our own request data only.
    path = _requested_path(response)
    if path is None:
        raise _invalid(response, "requested path")
    lines = [
        f'"@status": {response.status_code}',
        f'"content-digest": {digest}',
        f'"@method";req: {response.request.method.upper()}',
        f'"@path";req: {path}',
    ]
    if request_body:
        lines.append(f'"content-digest";req: {request_digest(request_body)}')
    lines.append(f'"@signature-params": {signature_input[len("sig1=") :]}')
    message = "\n".join(lines).encode("utf-8")

    # 5. Signature: the key named by `keyid` first, then the rest.
    try:
        signature_bytes = base64.b64decode(signature_match.group(1), validate=True)
    except (binascii.Error, ValueError):
        raise _invalid(response, "Signature encoding") from None
    ordered = sorted(
        signing.key_set.usable_keys, key=lambda key: key_id not in (key.kid, key.computed_kid)
    )
    verified = False
    for key in ordered:
        public_key = key.public_key_bytes
        if public_key is not None and ed25519_verify(public_key, message, signature_bytes):
            verified = True
            break
    if not verified:
        raise _invalid(response, "signature")

    # 6. The signed `created` is close to the signed `ts` (`meta.ts`, or quick-validate's
    # top-level `ts`). An error envelope has none, so only a 2xx must carry one.
    try:
        body = json.loads(response.content)
    except (json.JSONDecodeError, UnicodeDecodeError, RecursionError):
        body = None
    ts = _body_timestamp(body)
    if ts is None:
        if success:
            raise _invalid(response, "no timestamp in the reply")
        return
    if abs(created - ts) > CREATED_TOLERANCE_SECONDS:
        raise _invalid(response, "created is not close to ts")
