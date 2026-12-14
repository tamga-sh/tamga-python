"""AES-256-GCM encryption and decryption.

Decryption is shared by both checkout flows. Both keys come from ``tamga.crypto.hkdf``,
differing only in salt and ``info``; the decrypt operation itself is identical either way.
Encryption exists for the offline-activation state record, the one thing this SDK seals
itself (the server seals every other ciphertext), and takes associated data so a record
cannot be mistaken for any other AES-GCM blob.
"""

from __future__ import annotations

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def decrypt(
    key: bytes, nonce: bytes, ciphertext_and_tag: bytes, *, aad: bytes | None = None
) -> bytes:
    """Decrypt an AES-256-GCM ciphertext.

    Args:
        key: 32-byte AES key.
        nonce: 12-byte nonce.
        ciphertext_and_tag: Ciphertext with the 16-byte GCM tag appended, as
            produced by the server (``ciphertext || tag``).
        aad: Associated data the ciphertext was sealed with. The server's files
            carry none.

    Returns:
        The decrypted plaintext bytes.

    Raises:
        cryptography.exceptions.InvalidTag: If the tag doesn't verify (wrong
            key, corrupted/tampered data, wrong nonce or wrong associated data).
    """
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext_and_tag, aad)


def encrypt(key: bytes, nonce: bytes, plaintext: bytes, *, aad: bytes | None = None) -> bytes:
    """Encrypt with AES-256-GCM.

    The caller owns the nonce and must use a fresh random one per key and message:
    GCM with a repeated nonce under one key is broken.

    Args:
        key: 32-byte AES key.
        nonce: 12-byte nonce, never reused under ``key``.
        plaintext: The bytes to seal.
        aad: Associated data authenticated with, but not stored in, the ciphertext.

    Returns:
        The ciphertext with the 16-byte GCM tag appended.
    """
    return AESGCM(key).encrypt(nonce, plaintext, aad)
