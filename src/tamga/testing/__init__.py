"""Test-only ML-DSA-87 signer and signed-artefact builders for Tamga integrations.

**For tests only.** Never embed a key made here (or its public half) in a shipped
build, and never use it with real data: anyone who trusts such a key trusts every
file anyone signs with it. Production code verifies against the keys your account
publishes, compiled into your build; this module is how an *application's own tests*
produce the licence files, machine files, offline proofs and signed validation
replies the SDK's public verifiers accept, without re-implementing the wire format.

Everything is signed exactly as the server signs: pure ML-DSA-87 under the FIPS 204
context string of each format, over the same bytes. Nothing in the production
verification path depends on this package.

Example::

    from tamga.checkout import LicenseFile
    from tamga.testing import MlDsaTestKey, build_license_file, build_signing_key_set

    key = MlDsaTestKey.generate()
    pem = build_license_file(key, license_key="MY-TEST-KEY", encrypted=True)
    verified = LicenseFile.parse(pem).verify_with_key_set(
        build_signing_key_set(key), "MY-TEST-KEY"
    )
"""

from __future__ import annotations

from tamga.testing._builders import (
    build_license_file,
    build_machine_file,
    build_offline_proof,
    build_signed_validation_response,
)
from tamga.testing._key import SEED_LENGTH, MlDsaTestKey, build_signing_key_set
from tamga.testing._offline import (
    OfflineBundleParams,
    build_offline_bundle,
    offline_bundle_armour,
    offline_bundle_from_json,
    offline_bundle_payload,
)
from tamga.testing._payloads import (
    DEFAULT_ACCOUNT_ID,
    DEFAULT_FINGERPRINT,
    DEFAULT_LICENSE_ID,
    DEFAULT_LICENSE_KEY,
    DEFAULT_MACHINE_ID,
    DEFAULT_POLICY_ID,
    DEFAULT_PRODUCT_ID,
    PayloadLike,
    license_payload,
    machine_payload,
    offline_proof_payload,
    validation_response_body,
)

__all__ = [
    "DEFAULT_ACCOUNT_ID",
    "DEFAULT_FINGERPRINT",
    "DEFAULT_LICENSE_ID",
    "DEFAULT_LICENSE_KEY",
    "DEFAULT_MACHINE_ID",
    "DEFAULT_POLICY_ID",
    "DEFAULT_PRODUCT_ID",
    "SEED_LENGTH",
    "MlDsaTestKey",
    "OfflineBundleParams",
    "PayloadLike",
    "build_license_file",
    "build_offline_bundle",
    "build_machine_file",
    "build_offline_proof",
    "build_signed_validation_response",
    "build_signing_key_set",
    "license_payload",
    "machine_payload",
    "offline_bundle_armour",
    "offline_bundle_from_json",
    "offline_bundle_payload",
    "offline_proof_payload",
    "validation_response_body",
]
