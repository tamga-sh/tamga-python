r"""Signed validation responses: an RFC 9421 subset, ML-DSA-87 only (contract A5).

Without this, anything between the SDK and the server — a rogue host, a
TLS-intercepting proxy, an edited ``hosts`` file — can answer ``valid: true`` to
every validation. With ``TamgaConfig.response_signing`` set, the three
validation endpoints (``validate-key``, ``validate`` by id, quick-validate) are
asked to sign their reply with ``Tamga-Accept-Signature: algorithm="ml-dsa-87";
nonce="<nonce>"``, and the SDK refuses any reply that does not verify.

**Wire form.** A signed 2xx reply keeps its status and ``Content-Type`` but its
body is replaced by a JSON:API document that has only ``meta``::

    {"meta":{"signed":{
      "body": "<std-base64(the endpoint's original response body)>",
      "content_digest": "sha-512=:<std-base64(SHA-512(original body))>:",
      "signature_input": "sig1=(...);created=<unix>;keyid=\"<kid>\";alg=...;nonce=...",
      "signature": "sig1=:<std-base64(4627-byte ML-DSA-87 signature)>:"
    }}}

There are no signature headers: a 4627-byte signature is about 6.2 KB of base64,
more than a reverse proxy's default response-header buffer. The three last values
are the RFC 9421 ``Content-Digest``, ``Signature-Input`` and ``Signature`` field
values. The reply to a request that **had a body** (POST ``validate-key``, POST
``validate``) uses the 5-component form; the reply to a request **without** one
(GET quick-validate) uses the 4-component form, which lacks the final
``"content-digest";req``. The signature is pure ML-DSA-87 under the context string
``tamga/validation-response/v1`` over lines joined by ``\n`` (no trailing
newline): ``"@status"``, ``"content-digest"``, ``"@method";req``, ``"@path";req``,
then — 5-component form only — ``"content-digest";req``, and finally
``"@signature-params"`` (everything after ``sig1=`` in ``signature_input``).

**Request-body binding.** ``"content-digest";req`` is the digest of the request
body *exactly as sent*, recomputed here and never read from the reply: the SDK
serialises the body once, hashes those bytes and sends the same bytes, so the
signature covers the request the server received. Without it a hostile relay
could strip ``scope.fingerprint`` / ``entitlements`` / ``user`` / ``environment``
and forward the server's signed VALID of the unscoped call. Request bodies are
never compressed; response compression is fine, because the signature is inside
the (transparently decompressed) body.

**Verification order** — any failure is
:class:`~tamga.errors.ResponseSignatureInvalidError`, and neither the envelope
nor the inner body is ever returned:

1. the body is exactly ``{"meta":{"signed":{"body","content_digest",
   "signature_input","signature"}}}`` (four strings, no other member at any
   level, no duplicated key) and ``body`` is padded standard base64;
2. ``signature_input`` fully matches the form chosen by what *we* sent
   (5-component iff the request had a body); the other form is a downgrade;
3. the nonce is the one this request sent;
4. ``content_digest`` equals SHA-512 over the decoded body;
5. the signature base is rebuilt from the SDK's own request (status received,
   method, path cut at its first ``/v1/``, recomputed request digest);
6. ``signature`` is ``sig1=:<base64>:`` of exactly 4627 bytes and verifies under
   **the key whose ``kid`` equals ``keyid`` only** — never every key in the set,
   which would let a verdict signed with a retired or leaked key pass forever —
   and that key is live (``SigningKey.is_live``: status exactly ``"active"``
   and no ``retired`` value; anything else, an unknown status included, is
   refused): a reply is always signed with the active key (retired keys still
   verify files and proofs, which may predate a rotation);
7. ``|created - ts| <= 60`` s where ``ts`` is ``meta.ts``, or the top-level
   ``ts`` of quick-validate's flat reply. The local clock is never used.

On success the caller gets the decoded inner body, exactly what the endpoint
would have sent unsigned.

**Trust anchor.** The key set must be compiled into your build. A set fetched
from ``/signing-keys`` at runtime defeats the point: whoever can answer your
validation requests can answer that one too.

**Only 2xx replies are signed.** An error reply is not a verdict — it raises its
own :class:`~tamga.errors.TamgaError` — and the server never signs one.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
import secrets
from collections.abc import Callable
from dataclasses import dataclass

import httpx

from tamga._strict_json import DuplicateKeyError, loads_strict
from tamga.checkout.key_set import SigningKeySet
from tamga.checkout.license_file import parse_rfc3339_to_unix
from tamga.crypto.ml_dsa import SIGNATURE_LENGTH, VALIDATION_RESPONSE_CONTEXT
from tamga.crypto.ml_dsa import verify as ml_dsa_verify
from tamga.errors import ResponseSignatureInvalidError, ResponseSignatureMissingError

NONCE_BYTES = 24
"""CSPRNG bytes per nonce; base64url without padding makes 32 characters."""

CREATED_TOLERANCE_SECONDS = 60
"""Largest accepted ``|created - ts|``."""

_ACCEPT_HEADER = "Tamga-Accept-Signature"
# `[0-9]`, never `\d`: Python's `\d` also matches non-ASCII digits.
_PARAMS_TAIL = (
    r';created=([0-9]{1,12});keyid="([0-9a-f]{16})"'
    r';alg="ml-dsa-87";nonce="([A-Za-z0-9_-]{16,64})"'
)
_SIGNATURE_INPUT_4 = re.compile(
    r'sig1=\("@status" "content-digest" "@method";req "@path";req\)' + _PARAMS_TAIL
)
_SIGNATURE_INPUT_5 = re.compile(
    r'sig1=\("@status" "content-digest" "@method";req "@path";req "content-digest";req\)'
    + _PARAMS_TAIL
)
_SIGNATURE = re.compile(r"sig1=:([A-Za-z0-9+/]+={0,2}):")
_ENVELOPE_MEMBERS = frozenset({"body", "content_digest", "signature_input", "signature"})
_VALIDATION_SUFFIXES = ("/actions/validate", "/actions/validate-key")
# Recomputed by httpx from the new content; a stale value would be wrong.
_DROPPED_HEADERS = frozenset({"content-encoding", "content-length", "transfer-encoding"})


def new_nonce() -> str:
    """A fresh request nonce: 24 CSPRNG bytes as unpadded base64url (32 characters)."""
    return base64.urlsafe_b64encode(secrets.token_bytes(NONCE_BYTES)).rstrip(b"=").decode("ascii")


@dataclass(frozen=True)
class ResponseSigning:
    """Opt-in signed-response verification for the validation endpoints.

    Attributes:
        key_set: The keys a reply may be signed by — compiled into your build.
            See the module docstring on the trust anchor.
        require: ``True`` refuses a 2xx reply that is not a signed envelope
            (:class:`~tamga.errors.ResponseSignatureMissingError`), which is what
            defeats an attacker who simply strips the signature. ``False`` lets an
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
    return f'algorithm="ml-dsa-87"; nonce="{nonce}"'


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
    """``sha-512=:<std-base64>:`` over the exact body bytes (the ``Content-Digest`` form)."""
    return "sha-512=:" + base64.b64encode(hashlib.sha512(body).digest()).decode("ascii") + ":"


def _load_strict(content: bytes) -> object:
    """Parse JSON strictly (see ``tamga._strict_json``). ``None`` if unparsable.

    A duplicated key is not "unparsable": it raises ``DuplicateKeyError``, which
    each caller turns into its own verdict.
    """
    try:
        return loads_strict(content)
    except DuplicateKeyError:
        raise
    # ValueError also covers JSONDecodeError, UnicodeDecodeError and the int
    # string-conversion limit a number with thousands of digits trips.
    except (ValueError, RecursionError):
        return None


def _is_envelope_shaped(body: object) -> bool:
    """Whether a reply claims to be a signed envelope (``meta.signed`` is present)."""
    if not isinstance(body, dict):
        return False
    meta = body.get("meta")
    return isinstance(meta, dict) and "signed" in meta


def _open_envelope(body: object) -> tuple[bytes, str, str, str] | None:
    """Take a strictly shaped envelope apart: ``(inner body, digest, input, signature)``."""
    if not isinstance(body, dict) or set(body) != {"meta"}:
        return None
    meta = body["meta"]
    if not isinstance(meta, dict) or set(meta) != {"signed"}:
        return None
    signed = meta["signed"]
    if not isinstance(signed, dict) or set(signed) != _ENVELOPE_MEMBERS:
        return None
    if not all(isinstance(signed[member], str) for member in _ENVELOPE_MEMBERS):
        return None
    try:
        inner = base64.b64decode(signed["body"], validate=True)
    except (binascii.Error, ValueError):
        return None
    return inner, signed["content_digest"], signed["signature_input"], signed["signature"]


def _with_body(response: httpx.Response, content: bytes) -> httpx.Response:
    """A copy of ``response`` whose body is ``content``, the verified inner body."""
    headers = [
        (name, value)
        for name, value in response.headers.multi_items()
        if name.lower() not in _DROPPED_HEADERS
    ]
    return httpx.Response(
        status_code=response.status_code,
        headers=headers,
        content=content,
        request=response.request,
        extensions=response.extensions,
    )


def verify_response(
    response: httpx.Response,
    signing: ResponseSigning,
    nonce: str,
    request_body: bytes | None,
) -> httpx.Response:
    """Verify a signed validation reply and return it with the verified inner body.

    Args:
        response: The reply, with ``response.request`` set (as ``httpx`` does).
        signing: The caller's configuration.
        nonce: The nonce this request sent.
        request_body: The exact bytes this request sent as its body, or ``None``
            / empty when it had none. Chooses the expected form and feeds the
            ``"content-digest";req`` line; never read from the response.

    Returns:
        For a verified envelope, a response whose body is the decoded inner body
        (what the endpoint would have sent unsigned). A non-2xx reply, and an
        unsigned 2xx reply while ``require`` is off, are returned unchanged.

    Raises:
        ResponseSignatureMissingError: A 2xx reply is not a signed envelope and
            ``require`` is set.
        ResponseSignatureInvalidError: Any verification step failed.
    """
    if not 200 <= response.status_code < 300:
        return response

    try:
        wire = _load_strict(response.content)
    except DuplicateKeyError:
        raise _invalid(response, "envelope shape") from None

    if not _is_envelope_shaped(wire):
        if signing.require:
            raise ResponseSignatureMissingError(
                status=response.status_code,
                code="RESPONSE_SIGNATURE_MISSING",
                detail="the validation response carried no signature and signing is required",
            )
        return response

    # 1. The strict envelope.
    opened = _open_envelope(wire)
    if opened is None:
        raise _invalid(response, "envelope shape")
    inner, digest, signature_input, signature = opened

    # 2. Form, chosen by what we sent — never by what the reply claims.
    pattern = _SIGNATURE_INPUT_5 if request_body else _SIGNATURE_INPUT_4
    input_match = pattern.fullmatch(signature_input)
    if input_match is None:
        raise _invalid(response, "form")
    created = int(input_match.group(1))
    key_id = input_match.group(2)

    # 3. The nonce is this request's.
    if input_match.group(3) != nonce:
        raise _invalid(response, "nonce")

    # 4. The digest covers the body we were handed.
    if digest != request_digest(inner):
        raise _invalid(response, "content digest")

    # 5. Rebuild the signature base from our own request data only.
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

    # 6. Signature, under the key `keyid` names and no other.
    signature_match = _SIGNATURE.fullmatch(signature)
    if signature_match is None:
        raise _invalid(response, "signature shape")
    try:
        signature_bytes = base64.b64decode(signature_match.group(1), validate=True)
    except (binascii.Error, ValueError):
        raise _invalid(response, "signature encoding") from None
    if len(signature_bytes) != SIGNATURE_LENGTH:
        raise _invalid(response, "signature length")
    # A reply is live, so it is always signed with the active key. Retired keys
    # stay valid for licence files, machine files and offline proofs, which may
    # predate a rotation, but never for a reply. An allowlist: see `is_live`.
    key = signing.key_set.find(key_id)
    public_key = key.public_key_bytes if key is not None and key.is_ml_dsa_87 else None
    if key is None or public_key is None:
        raise _invalid(response, "unknown keyid")
    if not key.is_live:
        raise _invalid(response, "keyid names a key that is not active (retired or unknown status)")
    if not ml_dsa_verify(public_key, message, signature_bytes, context=VALIDATION_RESPONSE_CONTEXT):
        raise _invalid(response, "signature")

    # 7. The signed `created` is close to the signed `ts`.
    try:
        body = _load_strict(inner)
    except DuplicateKeyError:
        body = None
    ts = _body_timestamp(body)
    if ts is None:
        raise _invalid(response, "no timestamp in the reply")
    if abs(created - ts) > CREATED_TOLERANCE_SECONDS:
        raise _invalid(response, "created is not close to ts")

    return _with_body(response, inner)
