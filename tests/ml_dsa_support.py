"""Throwaway ML-DSA-87 keys and signing helpers shared by the offline-verification tests.

Test infrastructure only. Every signature is made with an explicit FIPS 204 context
string, exactly as the server signs, and public keys are exposed as the 2614-byte
SubjectPublicKeyInfo DER the server publishes. Do not use this to prove a wire
format: that is what the vendored server vectors under ``tests/fixtures/ml_dsa/`` are for.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey, MLDSA87PublicKey

from tamga.crypto.ml_dsa import (
    LICENSE_FILE_CONTEXT,
    MACHINE_FILE_CONTEXT,
    OFFLINE_PROOF_CONTEXT,
    VALIDATION_RESPONSE_CONTEXT,
    key_id,
)
from tamga.models.signing_key import SigningKey


@dataclass(frozen=True)
class MlDsaPublic:
    """The public half: what an application would embed."""

    key: MLDSA87PublicKey

    def spki_der(self) -> bytes:
        """The 2614-byte SubjectPublicKeyInfo DER the server publishes."""
        return self.key.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )

    def spki_b64(self) -> str:
        """``spki_der`` as standard base64, the published ``publicKey`` form."""
        return base64.b64encode(self.spki_der()).decode("ascii")

    def kid(self) -> str:
        """First 8 bytes of SHA-384 over the SPKI DER, lower-case hex."""
        return key_id(self.spki_der())

    def signing_key(self, status: str = "active") -> SigningKey:
        """A ``SigningKey`` record for this key."""
        return SigningKey.ml_dsa_87(self.spki_b64(), status=status)


@dataclass(frozen=True)
class MlDsaPrivate:
    """The signing half, producing 4627-byte ML-DSA-87 signatures."""

    key: MLDSA87PrivateKey

    def sign(self, message: bytes, *, context: bytes) -> bytes:
        """Pure ML-DSA-87 over ``message`` under ``context`` (``b""`` signs with none)."""
        return self.key.sign(message, context)

    def sign_license_file(self, message: bytes) -> bytes:
        """Sign as the server signs a licence file's ``enc``."""
        return self.sign(message, context=LICENSE_FILE_CONTEXT)

    def sign_machine_file(self, message: bytes) -> bytes:
        """Sign as the server signs a machine file's ``enc``."""
        return self.sign(message, context=MACHINE_FILE_CONTEXT)

    def sign_proof(self, message: bytes) -> bytes:
        """Sign as the server signs an offline proof's middle segment."""
        return self.sign(message, context=OFFLINE_PROOF_CONTEXT)

    def sign_response(self, message: bytes) -> bytes:
        """Sign as the server signs a validation response's signature base."""
        return self.sign(message, context=VALIDATION_RESPONSE_CONTEXT)

    def public(self) -> MlDsaPublic:
        """The matching public half."""
        return MlDsaPublic(self.key.public_key())


def generate_ml_dsa() -> tuple[MlDsaPrivate, MlDsaPublic]:
    """A fresh throwaway ML-DSA-87 keypair."""
    private = MlDsaPrivate(MLDSA87PrivateKey.generate())
    return private, private.public()


def load_ml_dsa(private_key_pkcs8_b64: str) -> MlDsaPrivate:
    """A signer from a base64 PKCS#8 private key (the vendored vectors carry one)."""
    key = serialization.load_der_private_key(base64.b64decode(private_key_pkcs8_b64), None)
    assert isinstance(key, MLDSA87PrivateKey)
    return MlDsaPrivate(key)
