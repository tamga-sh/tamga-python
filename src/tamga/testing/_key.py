"""A throwaway ML-DSA-87 signing key for tests (see :mod:`tamga.testing`)."""

from __future__ import annotations

import base64

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey

from tamga.checkout.key_set import SigningKeySet
from tamga.crypto.ml_dsa import CONTEXTS, key_id
from tamga.models.signing_key import ACTIVE_STATUS, RETIRED_STATUS, SigningKey

SEED_LENGTH = 32
"""Byte length of an ML-DSA-87 seed (the FIPS 204 ``xi`` value)."""


class MlDsaTestKey:
    """A test-only ML-DSA-87 key pair that signs exactly as the Tamga server does.

    The private half never leaves the object: there is no export, no import of any
    other private-key format, and ``repr`` shows only the ``kid``. Build one with
    :meth:`generate` or, for a reproducible fixture, :meth:`from_seed`.

    Test-only. Never embed a key made by this class in a shipped build and never use it
    with real data.
    """

    # Keeps pytest from trying to collect the class when a test module imports it.
    __test__ = False
    __slots__ = ("_private",)

    def __init__(self, private_key: MLDSA87PrivateKey) -> None:
        """Wrap a private key. Use :meth:`generate` or :meth:`from_seed` instead.

        Args:
            private_key: The ML-DSA-87 private key to sign with.
        """
        self._private = private_key

    @classmethod
    def generate(cls) -> MlDsaTestKey:
        """A fresh random key pair."""
        return cls(MLDSA87PrivateKey.generate())

    @classmethod
    def from_seed(cls, seed: bytes) -> MlDsaTestKey:
        """A deterministic key pair from a 32-byte FIPS 204 seed.

        The same seed always yields the same key, so a fixture can pin its public
        key. Signatures stay randomised (hedged): never compare two of them.

        Args:
            seed: Exactly 32 bytes.

        Returns:
            The key pair.

        Raises:
            ValueError: If ``seed`` is not 32 bytes.
        """
        if not isinstance(seed, bytes) or len(seed) != SEED_LENGTH:
            raise ValueError(f"an ML-DSA-87 seed is exactly {SEED_LENGTH} bytes")
        return cls(MLDSA87PrivateKey.from_seed_bytes(seed))

    @property
    def public_key_der(self) -> bytes:
        """The 2614-byte SubjectPublicKeyInfo DER, the form the server publishes."""
        return self._private.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )

    @property
    def public_key_b64(self) -> str:
        """:attr:`public_key_der` as standard base64 (the published ``publicKey``)."""
        return base64.b64encode(self.public_key_der).decode("ascii")

    @property
    def kid(self) -> str:
        """The key id: first 8 bytes of SHA-384 over the SPKI DER, lower-case hex."""
        return key_id(self.public_key_der)

    def signing_key(self, *, status: str = ACTIVE_STATUS) -> SigningKey:
        """This key's public half as a :class:`~tamga.models.signing_key.SigningKey`.

        Args:
            status: ``"active"`` (default) or ``"retired"``.

        Returns:
            The key record, ready for a :class:`~tamga.checkout.key_set.SigningKeySet`.
        """
        return SigningKey.ml_dsa_87(self.public_key_b64, status=status)

    def sign(self, message: bytes, *, context: bytes) -> bytes:
        """Pure ML-DSA-87 signature of ``message`` under one of Tamga's context strings.

        Args:
            message: The exact bytes to sign (never a digest).
            context: One of :data:`tamga.crypto.ml_dsa.CONTEXTS`, for example
                ``LICENSE_FILE_CONTEXT``.

        Returns:
            The raw 4627-byte signature.

        Raises:
            ValueError: If ``context`` is not one of Tamga's four context strings.
        """
        if context not in CONTEXTS:
            raise ValueError("unknown ML-DSA-87 context string")
        return self._private.sign(message, context)

    def sign_with_raw_context(self, message: bytes, *, context: bytes) -> bytes:
        """Sign under any context string, for **negative tests only**.

        Use it to prove that your code rejects a signature made for another format
        (a wrong context, or the empty one). Nothing produced here is a valid Tamga
        artefact.

        Args:
            message: The bytes to sign.
            context: Any context of at most 255 bytes.

        Returns:
            The raw 4627-byte signature.
        """
        return self._private.sign(message, context)

    def __repr__(self) -> str:
        """Show the ``kid`` only; never key material."""
        return f"MlDsaTestKey(kid={self.kid!r})"


def build_signing_key_set(current: MlDsaTestKey, *retired: MlDsaTestKey) -> SigningKeySet:
    """A key set with one active key and any number of retired ones.

    Mirrors what an account that has rotated its key publishes: files and proofs signed
    by a retired key still verify, a signed validation response must come from the
    active one.

    Args:
        current: The active key.
        *retired: Keys rotated out.

    Returns:
        The key set to verify against.
    """
    return SigningKeySet(
        [
            current.signing_key(status=ACTIVE_STATUS),
            *(key.signing_key(status=RETIRED_STATUS) for key in retired),
        ]
    )
