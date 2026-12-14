"""ML-DSA-87 verification, the FIPS 204 context strings, and the ``kid``.

ML-DSA-87 (FIPS 204, pure, security category 5) is the only asymmetric
signature Tamga produces (API 0.6.0 and later): licence files, machine files,
offline proofs, signed validation responses and offline activation bundles, all with the same
account key.

Wire encodings, all strict:

* **Public key** -- SubjectPublicKeyInfo DER, exactly 2614 bytes: the fixed
  22-byte prefix :data:`SPKI_PREFIX` (OID 2.16.840.1.101.3.4.3.19,
  ``id-ml-dsa-87``) followed by the 2592-byte raw key. Anything else is refused.
* **Signature** -- the raw FIPS 204 encoding, exactly 4627 bytes.
* **Context string** -- one per signed format (FIPS 204 section 5.2), so a
  signature made for one format never verifies as another, even over identical
  bytes. The caller picks it from what it set out to verify (the method that
  was called), never from anything in the input: a certificate's ``BEGIN``
  label is unsigned, so it is only checked against the expected kind. The
  library encodes the context as FIPS 204 requires (``0 || len || ctx || M``);
  it is never emulated by prepending it to the message.
"""

from __future__ import annotations

import hashlib

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PublicKey

LICENSE_FILE_CONTEXT: bytes = b"tamga/license-file/v1"
"""Context string of a licence file (``-----BEGIN LICENSE FILE-----``)."""

MACHINE_FILE_CONTEXT: bytes = b"tamga/machine-file/v1"
"""Context string of a machine file (``-----BEGIN MACHINE FILE-----``)."""

OFFLINE_PROOF_CONTEXT: bytes = b"tamga/offline-proof/v3"
"""Context string of a ``v3.`` offline proof."""

VALIDATION_RESPONSE_CONTEXT: bytes = b"tamga/validation-response/v1"
"""Context string of a signed validation response."""

OFFLINE_BUNDLE_CONTEXT: bytes = b"tamga/offline-bundle/v1"
"""Context string of an offline activation bundle (``.tamga``)."""

CONTEXTS: frozenset[bytes] = frozenset(
    {
        LICENSE_FILE_CONTEXT,
        MACHINE_FILE_CONTEXT,
        OFFLINE_PROOF_CONTEXT,
        VALIDATION_RESPONSE_CONTEXT,
        OFFLINE_BUNDLE_CONTEXT,
    }
)
"""Every context string Tamga signs with; :func:`verify` accepts no other."""

SPKI_PREFIX: bytes = bytes.fromhex("30820a32300b060960864801650304031303820a2100")
"""The fixed DER header of every ML-DSA-87 SubjectPublicKeyInfo."""

RAW_PUBLIC_KEY_LENGTH: int = 2592
"""Byte length of a raw ML-DSA-87 public key."""

SPKI_LENGTH: int = len(SPKI_PREFIX) + RAW_PUBLIC_KEY_LENGTH
"""Byte length of an ML-DSA-87 SubjectPublicKeyInfo DER (2614)."""

SIGNATURE_LENGTH: int = 4627
"""Byte length of an ML-DSA-87 signature."""

KEY_ID_LENGTH: int = 16
"""A ``kid`` is eight bytes of digest, as sixteen lower-case hex characters."""


class UnsupportedBackendError(RuntimeError):
    """The installed ``cryptography`` build cannot load ML-DSA-87 keys.

    A ``RuntimeError``, not a ``ValueError``, on purpose: the verify paths fold
    every ``ValueError`` into "not a valid signature" or "not a usable key", and
    an unusable crypto backend is neither. It is an installation problem that
    must reach the operator as itself.
    """


def load_public_key(spki_der: bytes) -> MLDSA87PublicKey:
    """Load an ML-DSA-87 public key from its SubjectPublicKeyInfo DER.

    Args:
        spki_der: The decoded public key, as the server publishes it.

    Returns:
        The key.

    Raises:
        ValueError: If the bytes are not a 2614-byte ML-DSA-87 SPKI.
        UnsupportedBackendError: If the installed ``cryptography`` cannot load
            ML-DSA-87 keys at all.
    """
    if len(spki_der) != SPKI_LENGTH or not spki_der.startswith(SPKI_PREFIX):
        raise ValueError(f"expected a {SPKI_LENGTH}-byte ML-DSA-87 SubjectPublicKeyInfo DER")
    try:
        return MLDSA87PublicKey.from_public_bytes(spki_der[len(SPKI_PREFIX) :])
    except UnsupportedAlgorithm as exc:
        raise UnsupportedBackendError(
            "the installed cryptography build cannot verify ML-DSA-87 (cryptography >= 48 "
            "with its bundled OpenSSL, or a build against OpenSSL >= 3.5 or AWS-LC, is required)"
        ) from exc


def verify(public_key_spki_der: bytes, message: bytes, signature: bytes, *, context: bytes) -> bool:
    """Verify a pure ML-DSA-87 signature made with a Tamga context string.

    Args:
        public_key_spki_der: The decoded SPKI DER public key (see
            :func:`load_public_key`).
        message: The exact bytes that were signed (not a digest of them).
        signature: The raw 4627-byte signature.
        context: One of :data:`CONTEXTS`, chosen by the API the caller used
            (never by a label or field of the input).

    Returns:
        ``True`` if the signature is valid, ``False`` otherwise. A malformed key
        or signature is ``False`` too, not an exception: a caller feeding an
        untrusted certificate gets a uniform "not valid" rather than an oracle
        for which part was wrong.

    Raises:
        ValueError: If ``context`` is not one of :data:`CONTEXTS`. That is a
            programming error, not a property of the signed data, so it is not
            folded into ``False``.
        UnsupportedBackendError: If the installed ``cryptography`` cannot load
            ML-DSA-87 keys. Never folded into ``False``, which would make every
            genuine signature look forged.
    """
    if context not in CONTEXTS:
        raise ValueError("unknown ML-DSA-87 context string")
    if len(signature) != SIGNATURE_LENGTH:
        return False
    try:
        public_key = load_public_key(public_key_spki_der)
        public_key.verify(signature, message, context)
        return True
    except (InvalidSignature, ValueError):
        return False


def key_id(public_key_spki_der: bytes) -> str:
    """The ``kid`` an offline file names, computed from a public key.

    The first eight bytes of SHA-384 over the key's **SPKI DER bytes**, as
    lower-case hex (sixteen characters). Not over the base64 text and not over
    the raw key: decode the published ``publicKey`` first.

    Args:
        public_key_spki_der: The decoded SPKI DER public key.

    Returns:
        Sixteen lower-case hex characters.
    """
    return hashlib.sha384(public_key_spki_der).digest()[:8].hex()
