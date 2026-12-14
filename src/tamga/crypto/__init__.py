"""Cryptographic primitives backing offline license/machine verification.

All primitives are built on the ``cryptography`` package
(``cryptography.hazmat.primitives``) — no bespoke crypto implementations.
Each module wraps exactly one primitive so a security review can be scoped
to exactly the files that changed; any change under this package requires
such a review before merge (see ``CONTRIBUTING.md``).

``ml_dsa`` is the one signature primitive (ML-DSA-87, FIPS 204, with a
context string per signed format). ``hkdf``
derives the AES-256 keys for **both** offline file types — the license-file
derivation is not a special case and is not a bare/naive transform.
"""

from __future__ import annotations

from tamga.crypto.aes_gcm import decrypt as aes_gcm_decrypt
from tamga.crypto.hkdf import (
    derive_license_file_key,
    derive_machine_file_key,
    derive_offline_state_key,
)
from tamga.crypto.ml_dsa import (
    LICENSE_FILE_CONTEXT,
    MACHINE_FILE_CONTEXT,
    OFFLINE_BUNDLE_CONTEXT,
    OFFLINE_PROOF_CONTEXT,
    VALIDATION_RESPONSE_CONTEXT,
    UnsupportedBackendError,
    key_id,
)
from tamga.crypto.ml_dsa import verify as ml_dsa_verify

__all__ = [
    "LICENSE_FILE_CONTEXT",
    "MACHINE_FILE_CONTEXT",
    "OFFLINE_BUNDLE_CONTEXT",
    "OFFLINE_PROOF_CONTEXT",
    "VALIDATION_RESPONSE_CONTEXT",
    "UnsupportedBackendError",
    "aes_gcm_decrypt",
    "derive_license_file_key",
    "derive_machine_file_key",
    "derive_offline_state_key",
    "key_id",
    "ml_dsa_verify",
]
