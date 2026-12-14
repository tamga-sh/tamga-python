"""Offline activation bundle builder (see :mod:`tamga.testing`).

The wire format of the server's bundle encoder, signed with a test key under the FIPS 204
context ``tamga/offline-bundle/v1``. A bundle wraps an **encrypted** licence file and
machine file (the licence key, and licence key plus fingerprint, as a check-out delivers
them). Pair it with a request built by :class:`tamga.offline.OfflineActivator` through
:meth:`OfflineBundleParams.answering`.

Test-only: never use a key made by this package with real data.
"""

from __future__ import annotations

import base64
import json
import secrets
import time
from dataclasses import dataclass, replace
from typing import Any

from tamga.crypto.ml_dsa import OFFLINE_BUNDLE_CONTEXT
from tamga.testing._builders import build_license_file, build_machine_file
from tamga.testing._key import MlDsaTestKey
from tamga.testing._payloads import (
    DEFAULT,
    DEFAULT_LICENSE_ID,
    DEFAULT_LICENSE_KEY,
    DEFAULT_MACHINE_ID,
    DEFAULT_POLICY_ID,
    DEFAULT_TTL_SECONDS,
    PayloadLike,
    _Default,
    license_payload,
    machine_payload,
)

_PEM_HEADER = "-----BEGIN TAMGA OFFLINE BUNDLE-----"
_PEM_FOOTER = "-----END TAMGA OFFLINE BUNDLE-----"
_ALG = "base64+ml-dsa-87"
_PEM_COLUMNS = 64
_REQUEST_PREFIX = "tor1."


def _uuid7_like() -> str:
    """A random lower-case UUID-shaped id, version nibble 7."""
    raw = bytearray(secrets.token_bytes(16))
    raw[6] = (raw[6] & 0x0F) | 0x70
    raw[8] = (raw[8] & 0x3F) | 0x80
    hexed = raw.hex()
    return f"{hexed[:8]}-{hexed[8:12]}-{hexed[12:16]}-{hexed[16:20]}-{hexed[20:]}"


@dataclass(frozen=True)
class OfflineBundleParams:
    """Everything a bundle carries. Replace a member to build a bundle wrong in exactly that way.

    Attributes:
        kind: ``activate`` or ``renew`` (a ``deactivate`` bundle does not exist).
        account_id: The account id.
        product_id: The product id.
        license: The licence file's payload mapping; sealed under :attr:`license_key`.
        machine: The machine file's payload mapping; sealed under :attr:`license_key` and
            :attr:`fingerprint`.
        license_key: The licence key the two files are derived from.
        fingerprint: The machine fingerprint (``data.attributes.fingerprint``).
        request_nonce: The request's nonce, echoed verbatim.
        request_digest: The request's digest (lower-case hex SHA-256 of its text).
        iat: Issue time (``meta.iat``), Unix seconds.
        jti: The bundle id (``data.id`` and ``meta.jti``).
        bundle_exp: ``meta.exp``. Left at its default the machine file's ``exp`` is written,
            as the server does; pass an int or ``None`` to write a disagreeing value.
    """

    kind: str
    account_id: str
    product_id: str
    license: dict[str, Any]
    machine: dict[str, Any]
    license_key: str
    fingerprint: str
    request_nonce: str
    request_digest: str
    iat: int
    jti: str
    bundle_exp: int | None | _Default = DEFAULT

    @classmethod
    def answering(
        cls,
        key: MlDsaTestKey,
        request_text: str,
        *,
        iat: int | None = None,
        ttl: int | None = DEFAULT_TTL_SECONDS,
        license_key: str = DEFAULT_LICENSE_KEY,
        license_id: str = DEFAULT_LICENSE_ID,
        machine_id: str = DEFAULT_MACHINE_ID,
        policy_id: str = DEFAULT_POLICY_ID,
        jti: str | None = None,
    ) -> OfflineBundleParams:
        """Parameters that answer ``request_text``.

        Kind, account, product, nonce, digest and fingerprint come from the request; the
        licence and machine payloads are pointed at each other and at the request, and
        both files are issued at ``iat``.

        Args:
            key: The signing key (supplies the files' ``kid``).
            request_text: A ``tor1.`` request of kind ``activate`` or ``renew``.
            iat: Issue time, Unix seconds. Defaults to now.
            ttl: Seconds both files stay valid after ``iat``; ``None`` for no ``exp``.
            license_key: The licence key.
            license_id: The licence's id.
            machine_id: The machine's id.
            policy_id: The policy's id.
            jti: The bundle id. Defaults to a random one.

        Raises:
            ValueError: If ``request_text`` is not an ``activate`` or ``renew`` request.
        """
        if not request_text.startswith(_REQUEST_PREFIX):
            raise ValueError("expected a tor1 request")
        body = request_text[len(_REQUEST_PREFIX) :]
        request = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        if request["kind"] not in ("activate", "renew"):
            raise ValueError(f"no bundle answers a {request['kind']} request")
        issued = iat if iat is not None else int(time.time())
        digest = _sha256_hex(request_text)
        return cls(
            kind=request["kind"],
            account_id=request["account_id"],
            product_id=request["product_id"],
            license=license_payload(
                key,
                license_id=license_id,
                product_id=request["product_id"],
                policy_id=policy_id,
                license_key=license_key,
                iat=issued,
                ttl=ttl,
            ),
            machine=machine_payload(
                key,
                machine_id=machine_id,
                license_id=license_id,
                policy_id=policy_id,
                fingerprint=request["fingerprint"],
                iat=issued,
                ttl=ttl,
            ),
            license_key=license_key,
            fingerprint=request["fingerprint"],
            request_nonce=request["nonce"],
            request_digest=digest,
            iat=issued,
            jti=jti if jti is not None else _uuid7_like(),
        )

    def with_changes(self, **changes: Any) -> OfflineBundleParams:
        """A copy with some members replaced."""
        return replace(self, **changes)

    def _meta_exp(self) -> int | None:
        if isinstance(self.bundle_exp, _Default):
            exp = self.machine.get("meta", {}).get("exp")
            return exp if isinstance(exp, int) else None
        return self.bundle_exp


def _sha256_hex(text: str) -> str:
    import hashlib

    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def offline_bundle_payload(key: MlDsaTestKey, params: OfflineBundleParams) -> dict[str, Any]:
    """The ``{data, meta}`` payload of a bundle, its two files signed by ``key``."""
    license_file = build_license_file(
        key, params.license, license_key=params.license_key, encrypted=True
    )
    machine_file = build_machine_file(
        key,
        params.machine,
        license_key=params.license_key,
        fingerprint=params.fingerprint,
        encrypted=True,
    )
    meta: dict[str, Any] = {"iat": params.iat}
    exp = params._meta_exp()
    if exp is not None:
        meta["exp"] = exp
    meta.update({"jti": params.jti, "kid": key.kid})
    return {
        "data": {
            "type": "offline-bundles",
            "id": params.jti,
            "attributes": {
                "kind": params.kind,
                "account_id": params.account_id,
                "product_id": params.product_id,
                "license_id": params.license["data"]["id"],
                "machine_id": params.machine["data"]["id"],
                "fingerprint": params.fingerprint,
                "request_nonce": params.request_nonce,
                "request_digest": params.request_digest,
                "license_file": license_file,
                "machine_file": machine_file,
            },
        },
        "meta": meta,
    }


def build_offline_bundle(key: MlDsaTestKey, params: OfflineBundleParams) -> str:
    """A ``.tamga`` text for ``params``, signed by ``key`` and wrapped at 64 columns."""
    payload = json.dumps(offline_bundle_payload(key, params), separators=(",", ":"))
    return offline_bundle_from_json(key, payload)


def offline_bundle_from_json(key: MlDsaTestKey, payload_json: PayloadLike) -> str:
    """A ``.tamga`` text over ``payload_json``, signed exactly as given (valid or not).

    Use it to reach a payload :class:`OfflineBundleParams` cannot express.
    """
    raw = payload_json if isinstance(payload_json, bytes) else str(payload_json).encode("utf-8")
    enc = base64.b64encode(raw).decode("ascii")
    return offline_bundle_armour(key, OFFLINE_BUNDLE_CONTEXT, enc, _ALG)


def offline_bundle_armour(key: MlDsaTestKey, context: bytes, enc: str, alg: str) -> str:
    """Sign ``enc`` under ``context`` and wrap it with ``alg``.

    For **negative tests**: a context other than the bundle's, or an unexpected ``alg``,
    produces a bundle no verifier accepts. Any context of at most 255 bytes is signed.
    """
    signature = base64.b64encode(key.sign_with_raw_context(enc.encode("utf-8"), context=context))
    envelope = json.dumps(
        {"enc": enc, "sig": signature.decode("ascii"), "alg": alg}, separators=(",", ":")
    )
    body = base64.b64encode(envelope.encode("utf-8")).decode("ascii")
    lines = [body[i : i + _PEM_COLUMNS] for i in range(0, len(body), _PEM_COLUMNS)]
    return "\n".join([_PEM_HEADER, *lines, _PEM_FOOTER])
