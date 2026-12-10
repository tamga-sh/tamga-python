"""``SigningKey`` — one public key an account has held, current or retired.

The resource behind ``GET /v1/accounts/{account_id}/signing-keys``, which
publishes an account's **whole** signing-key history. Retired keys are included
on purpose: a client holding an offline file signed before the last rotation
needs the key that signed it, and without one its only options are to fail
verification or to accept any key at all — the second of which defeats signing
entirely (``list_signing_keys.rs``).

Pair this with ``tamga.checkout.key_set.SigningKeySet`` to verify a ``.lic``,
machine file, offline proof or signed response against the whole set rather than
one embedded key.

⚠️ **``publicKey`` is the one camelCase attribute here.** ``SigningKeyAttributes``
(``accounts/serializer.rs:108-117``) is otherwise a snake_case struct —
``algorithm``, ``status``, ``created``, ``retired`` — with an explicit
``#[serde(rename = "publicKey")]`` on the public key alone. This SDK has already
shipped one bug of exactly this shape (``productId`` on the release resource,
read as ``product_id``), which is why ``tests/fixtures/signing_keys/`` carries a
response body whose keys were derived from the Rust struct rather than from
these field names.
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
from datetime import datetime

from tamga.crypto.ml_dsa import SPKI_LENGTH, key_id, load_public_key

ML_DSA_87_ALGORITHM: str = "ml_dsa_87"
"""The ``algorithm`` value the server writes for every key it publishes (API 0.6.0+).

Key selection filters on this value rather than assuming it, so a row for any
other algorithm is never handed to the ML-DSA-87 verifier.
"""

ACTIVE_STATUS: str = "active"
"""``status`` of the key currently signing new files. At most one per algorithm."""

RETIRED_STATUS: str = "retired"
"""``status`` of a key kept for verification only."""

ML_DSA_87_PUBLIC_KEY_LENGTH: int = SPKI_LENGTH
"""Byte length of an ML-DSA-87 SubjectPublicKeyInfo DER, once base64-decoded."""


@dataclass(frozen=True)
class SigningKey:
    """One published signing key.

    Constructible by hand on purpose. ``TamgaClient.accounts.list_signing_keys``
    is one source, but the route needs ``account.read``, which a license-key
    credential does not hold — so the embedded client doing offline
    verification is exactly the one that gets ``403`` from it. Pinning keys at
    build time with :meth:`ml_dsa_87` is the supported answer; an offline
    verifier that only works while it has a network is not offline.

    Attributes:
        kid: The key's id — the JSON:API resource ``id``, and the value an
            offline file's signed ``kid`` claim names. The server sets it from
            ``PublishedSigningKey.kid`` (``accounts/serializer.rs:119-123``:
            "The ``kid`` doubles as the resource id — it is what an offline file
            names"), so a fetched key needs no local hashing to be matched.
        algorithm: ``"ml_dsa_87"`` on every row the server publishes.
        public_key: The public key **exactly as published** — standard base64
            of the 2614-byte SubjectPublicKeyInfo DER. Use
            :attr:`public_key_bytes` for the decoded form.
        status: ``"active"`` or ``"retired"``. Deliberately a ``str`` and not an
            ``Enum``: the column's ``CHECK`` admits exactly those two today, but
            a future status must not fail the decode of a whole key set (the
            same leniency ``PolicyResource`` applies to its own enums).
        created: When the key was created. Wire name ``created``.
        retired: When the key was retired, or ``None`` while it is active. Wire
            name ``retired``, and **absent rather than null** when unset — the
            server skips the field entirely
            (``#[serde(skip_serializing_if = "Option::is_none")]``).
    """

    kid: str
    public_key: str
    algorithm: str = ML_DSA_87_ALGORITHM
    status: str = ACTIVE_STATUS
    created: datetime | None = None
    retired: datetime | None = None

    @classmethod
    def ml_dsa_87(cls, public_key: str, *, status: str = ACTIVE_STATUS) -> SigningKey:
        """Build an ML-DSA-87 key record from the published public key alone.

        The intended way to pin a key into an application: a caller who has the
        public key does not also need to be told its id, because the id is a
        pure function of the key (:func:`tamga.crypto.ml_dsa.key_id`).

        Args:
            public_key: The public key as the server publishes it — standard
                base64 of the 2614-byte SPKI DER (``mlDsa87PublicKey`` on the
                account, ``publicKey`` on a key-set entry).
            status: Defaults to ``"active"``. Pass ``RETIRED_STATUS`` when
                pinning a key you know has since been rotated out; nothing in
                verification depends on it, but
                :attr:`tamga.checkout.key_set.SigningKeySet` reports it back so
                a caller can tell a file issued before the last rotation from a
                current one.

        Returns:
            The key record, with ``kid`` derived locally. A ``public_key`` that
            is not an ML-DSA-87 SPKI yields an empty ``kid`` and a ``None``
            :attr:`public_key_bytes`; :meth:`SigningKeySet.from_public_keys`
            is the strict path that refuses it.
        """
        decoded = _decode_public_key(public_key)
        return cls(
            kid=key_id(decoded) if decoded is not None else "",
            public_key=public_key,
            algorithm=ML_DSA_87_ALGORITHM,
            status=status,
        )

    @property
    def computed_kid(self) -> str | None:
        """This key's id as derived locally from :attr:`public_key`.

        ``None`` when the key is not a usable ML-DSA-87 SPKI, so it can never equal a
        claimed ``kid``.
        """
        decoded = self.public_key_bytes
        return key_id(decoded) if decoded is not None else None

    @property
    def kid_is_self_consistent(self) -> bool:
        """Whether the published ``kid`` matches the one derived from the key.

        A cross-check, not a requirement — the served resource ``id`` **is** the
        ``kid``, so matching a fetched key never needs local hashing. Key
        selection accepts either spelling precisely so that a server which
        somehow mislabelled a key could not turn a file legitimately signed with
        it into a reported forgery. ``False`` here is worth reporting upstream;
        it is not something a client can fix.
        """
        return self.computed_kid == self.kid

    @property
    def public_key_bytes(self) -> bytes | None:
        """The decoded SPKI DER public key, or ``None`` if it is unusable.

        ``None`` for anything that is not standard base64 of an ML-DSA-87
        SubjectPublicKeyInfo — including the empty string an unpopulated column
        would produce, and a key of another algorithm. Returning ``None`` rather
        than raising lets a key set drop one unusable row without stranding every
        file the account has already signed;
        :meth:`tamga.checkout.key_set.SigningKeySet.from_public_keys` is the
        strict counterpart, for keys pinned by hand where a typo must fail at
        startup.
        """
        return _decode_public_key(self.public_key)

    @property
    def is_ml_dsa_87(self) -> bool:
        """Whether this key is an ML-DSA-87 key, compared case-insensitively."""
        return self.algorithm.lower() == ML_DSA_87_ALGORITHM

    @property
    def is_retired(self) -> bool:
        """Whether this key is retired — verification only, no longer signing.

        A file that verifies under a retired key is **authentic**. Nothing is
        wrong with it; it was simply issued before the account's last rotation,
        and whatever hands these out is due a fresh checkout.
        """
        return self.status.lower() == RETIRED_STATUS

    @property
    def is_live(self) -> bool:
        """Whether this key may verify a **live** signature: a signed validation reply.

        An allowlist, not the negation of :attr:`is_retired`: ``status`` must be
        exactly ``"active"`` and ``retired`` unset. An unknown, missing or
        differently cased status is not live, so a status the server adds later
        never widens what a reply may be signed with. Licence files, machine
        files and offline proofs ignore this and accept every key in the set.
        A key pinned with :meth:`ml_dsa_87` is live unless it was given
        ``status=RETIRED_STATUS``.
        """
        return self.status == ACTIVE_STATUS and self.retired is None


def _decode_public_key(public_key: str) -> bytes | None:
    """Decode a published key to its SPKI DER, or ``None`` if it is not an ML-DSA-87 SPKI.

    ``UnsupportedBackendError`` is not caught: a backend that cannot load any
    ML-DSA-87 key would otherwise make every key look unusable.
    """
    try:
        decoded = base64.b64decode(public_key, validate=True)
        load_public_key(decoded)
    except (binascii.Error, ValueError):
        return None
    return decoded
