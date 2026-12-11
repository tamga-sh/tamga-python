"""Builders that sign test artefacts in the server's exact format (see :mod:`tamga.testing`)."""

from __future__ import annotations

import base64
import json
import os
import re
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from tamga.checkout.license_file import ALG_ENCRYPTED as LICENSE_ALG_ENCRYPTED
from tamga.checkout.license_file import ALG_PLAIN as LICENSE_ALG_PLAIN
from tamga.checkout.license_file import PEM_FOOTER as LICENSE_FOOTER
from tamga.checkout.license_file import PEM_HEADER as LICENSE_HEADER
from tamga.checkout.license_file import parse_rfc3339_to_unix
from tamga.checkout.machine_file import ALG_ENCRYPTED as MACHINE_ALG_ENCRYPTED
from tamga.checkout.machine_file import ALG_PLAIN as MACHINE_ALG_PLAIN
from tamga.checkout.machine_file import PEM_FOOTER as MACHINE_FOOTER
from tamga.checkout.machine_file import PEM_HEADER as MACHINE_HEADER
from tamga.crypto.hkdf import derive_license_file_key, derive_machine_file_key
from tamga.crypto.ml_dsa import (
    LICENSE_FILE_CONTEXT,
    MACHINE_FILE_CONTEXT,
    OFFLINE_PROOF_CONTEXT,
    VALIDATION_RESPONSE_CONTEXT,
)
from tamga.response_signing import request_digest
from tamga.testing._key import MlDsaTestKey
from tamga.testing._payloads import (
    DEFAULT_FINGERPRINT,
    DEFAULT_LICENSE_KEY,
    PayloadLike,
    license_payload,
    machine_payload,
    offline_proof_payload,
    payload_bytes,
)

_NONCE = re.compile(r"[A-Za-z0-9_-]{16,64}")
_AES_GCM_NONCE_BYTES = 12


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _pem(header: str, footer: str, enc: str, signature: bytes, alg: str) -> str:
    certificate = json.dumps({"enc": enc, "sig": _b64(signature), "alg": alg})
    return f"{header}\n{_b64(certificate.encode('utf-8'))}\n{footer}"


def build_license_file(
    key: MlDsaTestKey,
    payload: PayloadLike | None = None,
    *,
    license_key: str = DEFAULT_LICENSE_KEY,
    encrypted: bool = False,
) -> str:
    """A signed ``.lic`` file, as the server's license checkout returns it.

    A plain file (``base64+ml-dsa-87``) embeds the payload in readable base64; an
    encrypted one (``aes-256-gcm+ml-dsa-87``) seals it under a key derived from
    ``license_key``. Either way the signature covers the ``enc`` string.

    Args:
        key: The signing key.
        payload: The payload: a mapping (see :func:`~tamga.testing.license_payload`),
            or raw JSON text/bytes signed exactly as given. Defaults to
            ``license_payload(key, license_key=license_key)``.
        license_key: The licence key an encrypted file is derived from.
        encrypted: Whether to build an encrypted file.

    Returns:
        The PEM text (``-----BEGIN LICENSE FILE-----`` ... ``-----END LICENSE FILE-----``).
    """
    if payload is None:
        payload = license_payload(key, license_key=license_key, attributes={"encrypted": encrypted})
    raw = payload_bytes(payload)
    if encrypted:
        nonce = os.urandom(_AES_GCM_NONCE_BYTES)
        sealed = AESGCM(derive_license_file_key(license_key)).encrypt(nonce, raw, None)
        raw = nonce + sealed
    enc = _b64(raw)
    signature = key.sign(enc.encode("ascii"), context=LICENSE_FILE_CONTEXT)
    alg = LICENSE_ALG_ENCRYPTED if encrypted else LICENSE_ALG_PLAIN
    return _pem(LICENSE_HEADER, LICENSE_FOOTER, enc, signature, alg)


def _signed_fingerprint(payload: PayloadLike) -> str | None:
    """The ``fingerprint`` attribute of a machine payload, when it can be read."""
    try:
        parsed = json.loads(payload_bytes(payload))
        value = parsed["data"]["attributes"]["fingerprint"]
    except (ValueError, KeyError, TypeError):
        return None
    return value if isinstance(value, str) else None


def build_machine_file(
    key: MlDsaTestKey,
    payload: PayloadLike | None = None,
    *,
    license_key: str = DEFAULT_LICENSE_KEY,
    fingerprint: str | None = None,
    encrypted: bool = False,
) -> str:
    """A signed machine file, as the server's machine checkout returns it.

    An encrypted file's ``enc`` is ``"<nonce_b64>.<cipher_b64>"`` and is sealed under a
    key derived from the licence key *and* the machine fingerprint.

    Args:
        key: The signing key.
        payload: The payload: a mapping (see :func:`~tamga.testing.machine_payload`),
            or raw JSON text/bytes signed exactly as given. Defaults to
            ``machine_payload(key)`` with the given fingerprint.
        license_key: The licence key an encrypted file is derived from.
        fingerprint: The machine fingerprint. Required for an encrypted file unless the
            payload carries ``data.attributes.fingerprint``.
        encrypted: Whether to build an encrypted file.

    Returns:
        The PEM text (``-----BEGIN MACHINE FILE-----`` ... ``-----END MACHINE FILE-----``).

    Raises:
        ValueError: If ``encrypted`` is set and no fingerprint is known.
    """
    if payload is None:
        payload = machine_payload(
            key, fingerprint=fingerprint if fingerprint is not None else DEFAULT_FINGERPRINT
        )
    raw = payload_bytes(payload)
    if encrypted:
        bound = fingerprint if fingerprint is not None else _signed_fingerprint(payload)
        if bound is None:
            raise ValueError("an encrypted machine file needs a fingerprint")
        nonce = os.urandom(_AES_GCM_NONCE_BYTES)
        sealed = AESGCM(derive_machine_file_key(license_key, bound)).encrypt(nonce, raw, None)
        enc = f"{_b64(nonce)}.{_b64(sealed)}"
        alg = MACHINE_ALG_ENCRYPTED
    else:
        enc = _b64(raw)
        alg = MACHINE_ALG_PLAIN
    signature = key.sign(enc.encode("ascii"), context=MACHINE_FILE_CONTEXT)
    return _pem(MACHINE_HEADER, MACHINE_FOOTER, enc, signature, alg)


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def build_offline_proof(key: MlDsaTestKey, payload: PayloadLike | None = None) -> str:
    """A signed offline proof, ``v3.<payload>.<signature>``, as machine proof generation returns.

    The signature covers the ASCII bytes of the base64url payload segment as transmitted.

    Args:
        key: The signing key.
        payload: The payload: a mapping (see :func:`~tamga.testing.offline_proof_payload`),
            or raw JSON text/bytes signed exactly as given. Defaults to
            ``offline_proof_payload(key)``.

    Returns:
        The proof string.
    """
    raw = payload_bytes(offline_proof_payload(key) if payload is None else payload)
    middle = _b64url(raw)
    signature = key.sign(middle.encode("ascii"), context=OFFLINE_PROOF_CONTEXT)
    return f"v3.{middle}.{_b64url(signature)}"


def _body_timestamp(body: bytes) -> int | None:
    """``meta.ts`` (or a flat reply's top-level ``ts``) of a reply body, as Unix seconds."""
    try:
        parsed = json.loads(body)
        meta = parsed.get("meta")
        stamp = meta.get("ts") if isinstance(meta, dict) else parsed.get("ts")
        return parse_rfc3339_to_unix(stamp) if isinstance(stamp, str) else None
    except (ValueError, AttributeError, RecursionError):
        return None


def build_signed_validation_response(
    key: MlDsaTestKey,
    body: PayloadLike,
    *,
    nonce: str,
    method: str,
    path: str,
    request_body: bytes | str | None = None,
    status: int = 200,
    created: int | None = None,
) -> str:
    """A signed validation reply: the body envelope the server sends for a signed request.

    Builds ``{"meta":{"signed":{"body","content_digest","signature_input","signature"}}}``
    with the RFC 9421 subset the SDK verifies: the five-component form when the request
    had a body, the four-component form when it had none.

    Args:
        key: The signing key. It must be an *active* key in the verifier's key set.
        body: The endpoint's original reply body (see
            :func:`~tamga.testing.validation_response_body`), signed exactly as given.
        nonce: The nonce the request sent in ``Tamga-Accept-Signature``
            (``[A-Za-z0-9_-]{16,64}``).
        method: The request method.
        path: The request path from ``/v1/`` on, without a query string.
        request_body: The exact request body bytes the SDK sent, or ``None`` for a
            request without one. A different byte string fails verification.
        status: The reply's HTTP status.
        created: The signature's ``created`` (Unix seconds). Defaults to the body's
            ``meta.ts`` (or flat ``ts``), else now: the verifier requires them within 60 s.

    Returns:
        The envelope as JSON text, to use as the reply body.

    Raises:
        ValueError: If ``nonce`` or ``path`` is not well formed.
    """
    if _NONCE.fullmatch(nonce) is None:
        raise ValueError("nonce must match [A-Za-z0-9_-]{16,64}")
    if not path.startswith("/v1/") or "?" in path:
        raise ValueError("path must start with /v1/ and carry no query string")
    inner = payload_bytes(body)
    request_bytes = request_body.encode("utf-8") if isinstance(request_body, str) else request_body
    if created is None:
        created = _body_timestamp(inner)
    if created is None:
        created = int(time.time())

    digest = request_digest(inner)
    bound = ' "content-digest";req' if request_bytes else ""
    params = (
        f'("@status" "content-digest" "@method";req "@path";req{bound})'
        f';created={created};keyid="{key.kid}";alg="ml-dsa-87";nonce="{nonce}"'
    )
    lines = [
        f'"@status": {status}',
        f'"content-digest": {digest}',
        f'"@method";req: {method.upper()}',
        f'"@path";req: {path}',
    ]
    if request_bytes:
        lines.append(f'"content-digest";req: {request_digest(request_bytes)}')
    lines.append(f'"@signature-params": {params}')
    signature = key.sign("\n".join(lines).encode("utf-8"), context=VALIDATION_RESPONSE_CONTEXT)
    return json.dumps(
        {
            "meta": {
                "signed": {
                    "body": _b64(inner),
                    "content_digest": digest,
                    "signature_input": f"sig1={params}",
                    "signature": f"sig1=:{_b64(signature)}:",
                }
            }
        },
        separators=(",", ":"),
    )
