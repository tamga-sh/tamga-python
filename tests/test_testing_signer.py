"""``tamga.testing``: every builder round-trips through the SDK's *public* verifiers.

The production verification path is exercised unchanged; these tests prove that what the
test signer produces is accepted, and that the ways it can be wrong are all refused.
"""

from __future__ import annotations

import base64
import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import UUID

import httpx
import pytest
from cryptography.exceptions import InvalidSignature

from tamga.checkout import (
    EncryptionRequired,
    EntitlementsMissing,
    LicenseExpired,
    LicenseFile,
    LicenseFileExpired,
    LicenseSuspended,
    LicenseVerifyOptions,
    MachineFile,
    MachineFileExpired,
    SigningKeySet,
    verify_license_and_machine,
)
from tamga.checkout.license_file import PEM_FOOTER as LICENSE_FOOTER
from tamga.checkout.license_file import PEM_HEADER as LICENSE_HEADER
from tamga.client import TamgaClient, TamgaConfig
from tamga.crypto.ml_dsa import (
    CONTEXTS,
    LICENSE_FILE_CONTEXT,
    MACHINE_FILE_CONTEXT,
    SIGNATURE_LENGTH,
    SPKI_LENGTH,
    key_id,
)
from tamga.crypto.ml_dsa import verify as ml_dsa_verify
from tamga.errors import ResponseSignatureInvalidError
from tamga.proof import MAX_AGE_UNLIMITED, verify_offline_proof_v3
from tamga.response_signing import ResponseSigning, verify_response
from tamga.testing import (
    DEFAULT_ACCOUNT_ID,
    DEFAULT_FINGERPRINT,
    DEFAULT_LICENSE_ID,
    DEFAULT_LICENSE_KEY,
    DEFAULT_MACHINE_ID,
    DEFAULT_POLICY_ID,
    DEFAULT_PRODUCT_ID,
    MlDsaTestKey,
    build_license_file,
    build_machine_file,
    build_offline_proof,
    build_signed_validation_response,
    build_signing_key_set,
    license_payload,
    machine_payload,
    offline_proof_payload,
    validation_response_body,
)
from tamga.transport import LicenseAuth

README = (Path(__file__).parent.parent / "README.md").read_text(encoding="utf-8")

NONCE = "q3JpX0dLm9wT2fV8aZcE1uYbN4sRhK7d"
ACCOUNT_PATH = f"/v1/accounts/{DEFAULT_ACCOUNT_ID}"
VALIDATE_KEY_PATH = f"{ACCOUNT_PATH}/licenses/actions/validate-key"
QUICK_VALIDATE_PATH = f"{ACCOUNT_PATH}/licenses/{DEFAULT_LICENSE_ID}/actions/validate"
#: Pinned so a change in the underlying library's seed expansion cannot go unnoticed.
SEED_ZERO_KID = "ee662f96ef0fd56e"


@pytest.fixture
def key() -> MlDsaTestKey:
    return MlDsaTestKey.generate()


def _resign(pem: str, header: str, footer: str, signer: MlDsaTestKey, context: bytes) -> str:
    """The same certificate, re-signed under another context (a wrong-format forgery)."""
    body = pem.removeprefix(header).removesuffix(footer).strip()
    cert = json.loads(base64.b64decode(body))
    cert["sig"] = base64.b64encode(
        signer.sign_with_raw_context(cert["enc"].encode("ascii"), context=context)
    ).decode()
    return f"{header}\n{base64.b64encode(json.dumps(cert).encode()).decode()}\n{footer}"


def _flip_enc(pem: str, header: str, footer: str) -> str:
    """The same certificate with one character of ``enc`` changed (the signature unchanged)."""
    body = pem.removeprefix(header).removesuffix(footer).strip()
    cert = json.loads(base64.b64decode(body))
    enc = cert["enc"]
    cert["enc"] = ("B" if enc[10] == "A" else "A").join([enc[:10], enc[11:]])
    return f"{header}\n{base64.b64encode(json.dumps(cert).encode()).decode()}\n{footer}"


class TestKey:
    def test_public_key_is_the_published_spki_and_kid_is_derived_from_it(
        self, key: MlDsaTestKey
    ) -> None:
        assert len(key.public_key_der) == SPKI_LENGTH
        assert base64.b64decode(key.public_key_b64, validate=True) == key.public_key_der
        assert key.kid == key_id(key.public_key_der)
        assert len(key.kid) == 16
        assert key.signing_key().kid_is_self_consistent

    def test_generated_keys_are_distinct(self) -> None:
        assert MlDsaTestKey.generate().kid != MlDsaTestKey.generate().kid

    def test_a_seed_gives_the_same_key_every_time(self) -> None:
        first = MlDsaTestKey.from_seed(bytes(32))
        second = MlDsaTestKey.from_seed(bytes(32))

        assert first.public_key_der == second.public_key_der
        assert first.kid == SEED_ZERO_KID
        assert MlDsaTestKey.from_seed(bytes(range(32))).kid != SEED_ZERO_KID

    @pytest.mark.parametrize("seed", [b"", bytes(31), bytes(33), "x" * 32, bytearray(32), None])
    def test_a_seed_that_is_not_32_bytes_is_refused(self, seed: Any) -> None:
        with pytest.raises(ValueError, match="32 bytes"):
            MlDsaTestKey.from_seed(seed)

    @pytest.mark.parametrize("context", sorted(CONTEXTS))
    def test_sign_makes_a_valid_signature_under_each_tamga_context(
        self, key: MlDsaTestKey, context: bytes
    ) -> None:
        signature = key.sign(b"message", context=context)

        assert len(signature) == SIGNATURE_LENGTH
        assert ml_dsa_verify(key.public_key_der, b"message", signature, context=context)
        for other in CONTEXTS - {context}:
            assert not ml_dsa_verify(key.public_key_der, b"message", signature, context=other)

    @pytest.mark.parametrize("context", [b"", b"tamga/license-file/v2", b"other"])
    def test_sign_refuses_a_context_tamga_does_not_use(
        self, key: MlDsaTestKey, context: bytes
    ) -> None:
        with pytest.raises(ValueError, match="context"):
            key.sign(b"message", context=context)

    @pytest.mark.parametrize("context", [b"", b"tamga/license-file/v2", b"other"])
    def test_a_raw_context_signature_never_verifies_as_a_tamga_format(
        self, key: MlDsaTestKey, context: bytes
    ) -> None:
        signature = key.sign_with_raw_context(b"message", context=context)

        assert len(signature) == SIGNATURE_LENGTH
        for tamga_context in CONTEXTS:
            assert not ml_dsa_verify(
                key.public_key_der, b"message", signature, context=tamga_context
            )

    def test_repr_shows_the_kid_and_no_key_material(self, key: MlDsaTestKey) -> None:
        text = f"{key!r} {key}"

        assert key.kid in text
        assert key.public_key_b64[:32] not in text
        assert not hasattr(key, "__dict__")

    def test_pytest_does_not_collect_the_class(self) -> None:
        assert MlDsaTestKey.__test__ is False

    def test_the_production_package_does_not_import_the_test_signer(self) -> None:
        code = (
            "import sys, tamga, tamga.checkout, tamga.proof, tamga.response_signing; "
            "sys.exit(1 if 'tamga.testing' in sys.modules else 0)"
        )

        assert subprocess.run([sys.executable, "-I", "-c", code], check=False).returncode == 0


class TestLicenseFile:
    @pytest.mark.parametrize("encrypted", [False, True])
    def test_round_trips_through_the_public_verifier(
        self, key: MlDsaTestKey, encrypted: bool
    ) -> None:
        pem = build_license_file(key, license_key=DEFAULT_LICENSE_KEY, encrypted=encrypted)

        parsed = LicenseFile.parse(pem)
        licence = parsed.verify(key.public_key_der, DEFAULT_LICENSE_KEY)

        assert pem.startswith(LICENSE_HEADER) and pem.endswith(LICENSE_FOOTER)
        assert parsed.alg == ("aes-256-gcm+ml-dsa-87" if encrypted else "base64+ml-dsa-87")
        assert licence.id == DEFAULT_LICENSE_ID
        assert licence.attributes["key"] == DEFAULT_LICENSE_KEY
        assert licence.attributes["product_id"] == DEFAULT_PRODUCT_ID
        assert licence.attributes["policy_id"] == DEFAULT_POLICY_ID
        assert licence.attributes["encrypted"] is encrypted

    def test_a_plain_file_needs_no_licence_key_to_read(self, key: MlDsaTestKey) -> None:
        pem = build_license_file(key)

        assert LicenseFile.parse(pem).verify(key.public_key_der).id == DEFAULT_LICENSE_ID

    def test_an_encrypted_file_is_unreadable_under_another_licence_key(
        self, key: MlDsaTestKey
    ) -> None:
        from cryptography.exceptions import InvalidTag

        pem = build_license_file(key, license_key="RIGHT-KEY", encrypted=True)

        with pytest.raises(InvalidTag):
            LicenseFile.parse(pem).verify(key.public_key_der, "WRONG-KEY")

    def test_the_default_payload_carries_the_signed_claims(self, key: MlDsaTestKey) -> None:
        verified = LicenseFile.parse(build_license_file(key)).verify_with_key_set(
            build_signing_key_set(key), DEFAULT_LICENSE_KEY
        )

        assert verified.claims.kid == key.kid
        assert verified.claims.exp is not None
        assert verified.claims.exp - verified.claims.iat == 3600
        assert verified.key.kid == key.kid

    def test_every_payload_field_is_overridable(self, key: MlDsaTestKey) -> None:
        other_product = "018f2f3a-0000-7000-8000-0000000000d9"
        payload = license_payload(
            key,
            license_id="018f2f3a-0000-7000-8000-0000000000b9",
            product_id=other_product,
            entitlements=["alpha", "beta"],
            attributes={"max_machines": 42, "metadata": {"tier": "gold"}},
            ttl=None,
            jti="my-jti",
            kid="custom-kid",
        )

        verified = LicenseFile.parse(build_license_file(key, payload)).verify_with_key_set(
            build_signing_key_set(key),
            DEFAULT_LICENSE_KEY,
            options=LicenseVerifyOptions(
                expected_product_id=other_product, required_entitlements=["alpha"]
            ),
        )

        assert verified.license.attributes["max_machines"] == 42
        assert verified.license.attributes["metadata"] == {"tier": "gold"}
        assert verified.license.attributes["entitlements"] == ["alpha", "beta"]
        assert verified.claims.exp is None
        assert (verified.claims.jti, verified.claims.kid) == ("my-jti", "custom-kid")

    def test_a_missing_entitlement_is_reported_by_the_verifier(self, key: MlDsaTestKey) -> None:
        pem = build_license_file(key, license_payload(key, entitlements=["alpha"]))

        with pytest.raises(EntitlementsMissing):
            LicenseFile.parse(pem).verify(
                key.public_key_der,
                options=LicenseVerifyOptions(required_entitlements=["gamma"]),
            )

    def test_a_suspended_licence_is_reported_by_the_verifier(self, key: MlDsaTestKey) -> None:
        pem = build_license_file(key, license_payload(key, suspended=True))

        with pytest.raises(LicenseSuspended):
            LicenseFile.parse(pem).verify(key.public_key_der)

    def test_a_perpetual_licence_has_no_expiry(self, key: MlDsaTestKey) -> None:
        pem = build_license_file(key, license_payload(key, expiry=None))

        licence = LicenseFile.parse(pem).verify(key.public_key_der)

        assert licence.attributes["expiry"] is None

    def test_an_aware_datetime_expiry_is_written_in_the_server_form(
        self, key: MlDsaTestKey
    ) -> None:
        expiry = datetime(2031, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
        payload = license_payload(key, expiry=expiry)

        assert payload["data"]["attributes"]["expiry"] == "2031-01-02T03:04:05.000Z"

    def test_a_naive_datetime_expiry_is_refused(self, key: MlDsaTestKey) -> None:
        with pytest.raises(ValueError, match="timezone-aware"):
            license_payload(key, expiry=datetime(2031, 1, 2))

    def test_a_file_past_its_signed_exp_is_expired(self, key: MlDsaTestKey) -> None:
        pem = build_license_file(key, license_payload(key, iat=1_700_000_000, ttl=60))

        with pytest.raises(LicenseFileExpired):
            LicenseFile.parse(pem).verify(key.public_key_der, now=1_700_000_000 + 3600)

    def test_a_licence_past_its_own_expiry_is_expired(self, key: MlDsaTestKey) -> None:
        pem = build_license_file(
            key, license_payload(key, expiry="2020-01-01T00:00:00.000Z", ttl=None)
        )

        with pytest.raises(LicenseExpired):
            LicenseFile.parse(pem).verify(key.public_key_der)

    @pytest.mark.parametrize("raw", ["text", "bytes"])
    def test_a_raw_payload_is_signed_exactly_as_given(self, key: MlDsaTestKey, raw: str) -> None:
        text = json.dumps(license_payload(key), indent=2, sort_keys=True)
        payload: str | bytes = text if raw == "text" else text.encode()

        pem = build_license_file(key, payload)

        enc = LicenseFile.parse(pem).enc
        assert base64.b64decode(enc) == text.encode()
        assert LicenseFile.parse(pem).verify(key.public_key_der).id == DEFAULT_LICENSE_ID

    def test_a_raw_payload_in_an_encrypted_file_is_sealed_verbatim(self, key: MlDsaTestKey) -> None:
        text = json.dumps(license_payload(key, license_key="K"), indent=1)

        pem = build_license_file(key, text, license_key="K", encrypted=True)

        assert LicenseFile.parse(pem).verify(key.public_key_der, "K").attributes["key"] == "K"

    def test_require_encrypted_refuses_the_plain_file_and_accepts_the_encrypted_one(
        self, key: MlDsaTestKey
    ) -> None:
        options = LicenseVerifyOptions(require_encrypted=True)

        with pytest.raises(EncryptionRequired):
            LicenseFile.parse(build_license_file(key)).verify(key.public_key_der, options=options)
        LicenseFile.parse(build_license_file(key, encrypted=True)).verify(
            key.public_key_der, DEFAULT_LICENSE_KEY, options=options
        )

    @pytest.mark.parametrize("encrypted", [False, True])
    def test_the_payload_helper_does_not_change_the_input(
        self, key: MlDsaTestKey, encrypted: bool
    ) -> None:
        attributes = {"max_machines": 1}

        license_payload(key, attributes=attributes)
        build_license_file(key, encrypted=encrypted)

        assert attributes == {"max_machines": 1}


class TestLicenseFileNegatives:
    def test_another_key_does_not_verify(self, key: MlDsaTestKey) -> None:
        pem = build_license_file(key)

        with pytest.raises(InvalidSignature):
            LicenseFile.parse(pem).verify(MlDsaTestKey.generate().public_key_der)

    def test_a_signature_for_another_format_does_not_verify(self, key: MlDsaTestKey) -> None:
        pem = _resign(
            build_license_file(key), LICENSE_HEADER, LICENSE_FOOTER, key, MACHINE_FILE_CONTEXT
        )

        with pytest.raises(InvalidSignature):
            LicenseFile.parse(pem).verify(key.public_key_der)

    def test_the_empty_context_does_not_verify(self, key: MlDsaTestKey) -> None:
        pem = _resign(build_license_file(key), LICENSE_HEADER, LICENSE_FOOTER, key, b"")

        with pytest.raises(InvalidSignature):
            LicenseFile.parse(pem).verify(key.public_key_der)

    @pytest.mark.parametrize("encrypted", [False, True])
    def test_a_tampered_byte_does_not_verify(self, key: MlDsaTestKey, encrypted: bool) -> None:
        pem = _flip_enc(
            build_license_file(key, encrypted=encrypted), LICENSE_HEADER, LICENSE_FOOTER
        )

        with pytest.raises(InvalidSignature):
            LicenseFile.parse(pem).verify(key.public_key_der, DEFAULT_LICENSE_KEY)

    def test_a_key_set_without_the_signer_does_not_verify(self, key: MlDsaTestKey) -> None:
        pem = build_license_file(key)

        with pytest.raises(InvalidSignature):
            LicenseFile.parse(pem).verify_with_key_set(
                build_signing_key_set(MlDsaTestKey.generate()), DEFAULT_LICENSE_KEY
            )


class TestMachineFile:
    @pytest.mark.parametrize("encrypted", [False, True])
    def test_round_trips_through_the_public_verifier(
        self, key: MlDsaTestKey, encrypted: bool
    ) -> None:
        pem = build_machine_file(
            key,
            license_key=DEFAULT_LICENSE_KEY,
            fingerprint=DEFAULT_FINGERPRINT,
            encrypted=encrypted,
        )

        parsed = MachineFile.parse(pem)
        machine = parsed.verify(key.public_key_der, None, DEFAULT_LICENSE_KEY, DEFAULT_FINGERPRINT)

        assert parsed.alg == ("aes-256-gcm+ml-dsa-87" if encrypted else "base64+ml-dsa-87")
        assert ("." in parsed.enc) is encrypted
        assert machine.id == DEFAULT_MACHINE_ID
        assert machine.fingerprint == DEFAULT_FINGERPRINT
        assert machine.license_id == UUID(DEFAULT_LICENSE_ID)
        assert machine.policy_id == UUID(DEFAULT_POLICY_ID)

    def test_the_fingerprint_flows_into_the_default_payload(self, key: MlDsaTestKey) -> None:
        pem = build_machine_file(key, fingerprint="my-box", encrypted=True)

        machine = MachineFile.parse(pem).verify(
            key.public_key_der, None, DEFAULT_LICENSE_KEY, "my-box"
        )

        assert machine.fingerprint == "my-box"

    def test_an_encrypted_file_takes_its_fingerprint_from_the_payload(
        self, key: MlDsaTestKey
    ) -> None:
        payload = machine_payload(key, fingerprint="from-payload")

        pem = build_machine_file(key, payload, encrypted=True)

        machine = MachineFile.parse(pem).verify(
            key.public_key_der, None, DEFAULT_LICENSE_KEY, "from-payload"
        )
        assert machine.fingerprint == "from-payload"

    @pytest.mark.parametrize("raw", [b"not json", b'{"data": {"id": "x"}}', b"[]"])
    def test_an_encrypted_raw_payload_without_a_readable_fingerprint_needs_one(
        self, key: MlDsaTestKey, raw: bytes
    ) -> None:
        with pytest.raises(ValueError, match="needs a fingerprint"):
            build_machine_file(key, raw, encrypted=True)

    def test_an_encrypted_raw_payload_is_sealed_under_the_given_fingerprint(
        self, key: MlDsaTestKey
    ) -> None:
        text = json.dumps(machine_payload(key, fingerprint="fp"), indent=1)

        pem = build_machine_file(key, text, fingerprint="fp", encrypted=True)

        machine = MachineFile.parse(pem).verify(key.public_key_der, None, DEFAULT_LICENSE_KEY, "fp")
        assert machine.fingerprint == "fp"

    def test_a_plain_file_for_another_fingerprint_is_refused(self, key: MlDsaTestKey) -> None:
        from tamga.checkout import FingerprintMismatch

        pem = build_machine_file(key, fingerprint="box-a")

        with pytest.raises(FingerprintMismatch):
            MachineFile.parse(pem).verify(key.public_key_der, None, None, "box-b")

    def test_an_encrypted_file_is_bound_to_its_fingerprint(self, key: MlDsaTestKey) -> None:
        from cryptography.exceptions import InvalidTag

        pem = build_machine_file(key, fingerprint="box-a", encrypted=True)

        with pytest.raises(InvalidTag):
            MachineFile.parse(pem).verify(key.public_key_der, None, DEFAULT_LICENSE_KEY, "box-b")

    def test_a_file_past_its_signed_exp_is_expired(self, key: MlDsaTestKey) -> None:
        pem = build_machine_file(key, machine_payload(key, iat=1_700_000_000, ttl=60))

        with pytest.raises(MachineFileExpired):
            MachineFile.parse(pem).verify(
                key.public_key_der, None, None, DEFAULT_FINGERPRINT, now=1_700_000_000 + 3600
            )

    def test_another_key_does_not_verify(self, key: MlDsaTestKey) -> None:
        pem = build_machine_file(key)

        with pytest.raises(InvalidSignature):
            MachineFile.parse(pem).verify(MlDsaTestKey.generate().public_key_der)

    def test_a_licence_file_signature_does_not_verify_as_a_machine_file(
        self, key: MlDsaTestKey
    ) -> None:
        from tamga.checkout.machine_file import PEM_FOOTER, PEM_HEADER

        pem = _resign(build_machine_file(key), PEM_HEADER, PEM_FOOTER, key, LICENSE_FILE_CONTEXT)

        with pytest.raises(InvalidSignature):
            MachineFile.parse(pem).verify(key.public_key_der)

    def test_a_tampered_byte_does_not_verify(self, key: MlDsaTestKey) -> None:
        from tamga.checkout.machine_file import PEM_FOOTER, PEM_HEADER

        pem = _flip_enc(build_machine_file(key), PEM_HEADER, PEM_FOOTER)

        with pytest.raises(InvalidSignature):
            MachineFile.parse(pem).verify(key.public_key_der)


class TestLicenseAndMachinePair:
    @pytest.mark.parametrize("encrypted", [False, True])
    def test_a_pair_verifies_together(self, key: MlDsaTestKey, encrypted: bool) -> None:
        licence = build_license_file(key, encrypted=encrypted)
        machine = build_machine_file(key, encrypted=encrypted)

        pair = verify_license_and_machine(
            licence,
            machine,
            DEFAULT_LICENSE_KEY,
            DEFAULT_FINGERPRINT,
            build_signing_key_set(key),
            LicenseVerifyOptions(
                expected_product_id=DEFAULT_PRODUCT_ID,
                require_encrypted=encrypted,
                require_expiry=True,
            ),
        )

        assert pair.license.license.id == DEFAULT_LICENSE_ID
        assert pair.machine.machine.license_id == UUID(DEFAULT_LICENSE_ID)

    def test_a_machine_of_another_licence_is_refused(self, key: MlDsaTestKey) -> None:
        from tamga.checkout import LicenseMismatch

        machine = build_machine_file(
            key, machine_payload(key, license_id="018f2f3a-0000-7000-8000-0000000000b8")
        )

        with pytest.raises(LicenseMismatch):
            verify_license_and_machine(
                build_license_file(key),
                machine,
                DEFAULT_LICENSE_KEY,
                DEFAULT_FINGERPRINT,
                build_signing_key_set(key),
            )


class TestOfflineProof:
    def test_round_trips_through_the_public_verifier(self, key: MlDsaTestKey) -> None:
        proof = build_offline_proof(key, offline_proof_payload(key, dataset={"nonce": "n-1"}))

        verified = verify_offline_proof_v3(
            proof,
            build_signing_key_set(key),
            account_id=DEFAULT_ACCOUNT_ID,
            machine_id=DEFAULT_MACHINE_ID,
            fingerprint=DEFAULT_FINGERPRINT,
            max_age=60,
            license_id=DEFAULT_LICENSE_ID,
            product_id=DEFAULT_PRODUCT_ID,
            dataset={"nonce": "n-1"},
        )

        assert proof.startswith("v3.") and proof.count(".") == 2
        assert verified.kid == key.kid
        assert verified.license["status"] == "ACTIVE"
        assert verified.key.kid == key.kid

    def test_the_payload_keeps_the_servers_wire_order(self, key: MlDsaTestKey) -> None:
        assert list(offline_proof_payload(key)) == [
            "v", "iat", "kid", "account", "license", "machine", "dataset",
        ]  # fmt: skip

    def test_the_default_payload_verifies(self, key: MlDsaTestKey) -> None:
        verify_offline_proof_v3(
            build_offline_proof(key),
            build_signing_key_set(key),
            account_id=DEFAULT_ACCOUNT_ID,
            machine_id=DEFAULT_MACHINE_ID,
            fingerprint=DEFAULT_FINGERPRINT,
            max_age=MAX_AGE_UNLIMITED,
        )

    def test_a_suspended_licence_in_the_proof_is_reported(self, key: MlDsaTestKey) -> None:
        from tamga.checkout import LicenseSuspended as Suspended

        proof = build_offline_proof(key, offline_proof_payload(key, suspended=True))

        with pytest.raises(Suspended):
            verify_offline_proof_v3(
                proof,
                build_signing_key_set(key),
                account_id=DEFAULT_ACCOUNT_ID,
                machine_id=DEFAULT_MACHINE_ID,
                fingerprint=DEFAULT_FINGERPRINT,
                max_age=60,
            )

    def test_an_old_proof_is_too_old(self, key: MlDsaTestKey) -> None:
        from tamga.checkout import ProofTooOld

        proof = build_offline_proof(key, offline_proof_payload(key, iat=1_700_000_000))

        with pytest.raises(ProofTooOld):
            verify_offline_proof_v3(
                proof,
                build_signing_key_set(key),
                account_id=DEFAULT_ACCOUNT_ID,
                machine_id=DEFAULT_MACHINE_ID,
                fingerprint=DEFAULT_FINGERPRINT,
                max_age=60,
                now=1_700_000_000 + 3600,
            )

    @pytest.mark.parametrize("raw", ["text", "bytes"])
    def test_a_raw_payload_is_signed_exactly_as_given(self, key: MlDsaTestKey, raw: str) -> None:
        text = json.dumps(offline_proof_payload(key, dataset=[1, 2]), indent=2)
        payload: str | bytes = text if raw == "text" else text.encode()

        proof = build_offline_proof(key, payload)

        middle = proof.split(".")[1]
        assert base64.urlsafe_b64decode(middle + "=" * (-len(middle) % 4)) == text.encode()

    def test_a_signature_for_another_format_does_not_verify(self, key: MlDsaTestKey) -> None:
        middle = build_offline_proof(key).split(".")[1]
        wrong = base64.urlsafe_b64encode(
            key.sign(middle.encode("ascii"), context=LICENSE_FILE_CONTEXT)
        ).rstrip(b"=")

        with pytest.raises(InvalidSignature):
            verify_offline_proof_v3(
                f"v3.{middle}.{wrong.decode()}",
                build_signing_key_set(key),
                account_id=DEFAULT_ACCOUNT_ID,
                machine_id=DEFAULT_MACHINE_ID,
                fingerprint=DEFAULT_FINGERPRINT,
                max_age=60,
            )

    def test_a_tampered_byte_does_not_verify(self, key: MlDsaTestKey) -> None:
        version, middle, signature = build_offline_proof(key).split(".")
        tampered = ("B" if middle[10] == "A" else "A").join([middle[:10], middle[11:]])

        with pytest.raises(InvalidSignature):
            verify_offline_proof_v3(
                f"{version}.{tampered}.{signature}",
                build_signing_key_set(key),
                account_id=DEFAULT_ACCOUNT_ID,
                machine_id=DEFAULT_MACHINE_ID,
                fingerprint=DEFAULT_FINGERPRINT,
                max_age=60,
            )

    def test_another_key_does_not_verify(self, key: MlDsaTestKey) -> None:
        with pytest.raises(InvalidSignature):
            verify_offline_proof_v3(
                build_offline_proof(key),
                build_signing_key_set(MlDsaTestKey.generate()),
                account_id=DEFAULT_ACCOUNT_ID,
                machine_id=DEFAULT_MACHINE_ID,
                fingerprint=DEFAULT_FINGERPRINT,
                max_age=60,
            )


def _reply(envelope: str, *, method: str, path: str, request_body: bytes | None) -> httpx.Response:
    request = httpx.Request(method, f"https://api.example.test{path}", content=request_body)
    return httpx.Response(
        200,
        content=envelope.encode(),
        headers={"Content-Type": "application/vnd.api+json"},
        request=request,
    )


class TestSignedValidationResponse:
    def test_a_reply_to_a_request_with_a_body_verifies(self, key: MlDsaTestKey) -> None:
        request_body = b'{"key":"K","scope":{"product":"p"}}'
        body = validation_response_body()
        envelope = build_signed_validation_response(
            key, body, nonce=NONCE, method="POST", path=VALIDATE_KEY_PATH, request_body=request_body
        )

        verified = verify_response(
            _reply(envelope, method="POST", path=VALIDATE_KEY_PATH, request_body=request_body),
            ResponseSigning(build_signing_key_set(key), require=True),
            NONCE,
            request_body,
        )

        assert json.loads(verified.content) == body
        assert json.loads(envelope)["meta"]["signed"]["signature_input"].count("req") == 3

    def test_a_reply_to_a_request_without_a_body_verifies(self, key: MlDsaTestKey) -> None:
        envelope = build_signed_validation_response(
            key,
            validation_response_body(),
            nonce=NONCE,
            method="get",
            path=QUICK_VALIDATE_PATH,
        )

        verified = verify_response(
            _reply(envelope, method="GET", path=QUICK_VALIDATE_PATH, request_body=None),
            ResponseSigning(build_signing_key_set(key), require=True),
            NONCE,
            None,
        )

        assert json.loads(verified.content)["meta"]["valid"] is True
        assert json.loads(envelope)["meta"]["signed"]["signature_input"].count("req") == 2

    def test_a_string_request_body_is_signed_as_its_utf8_bytes(self, key: MlDsaTestKey) -> None:
        envelope = build_signed_validation_response(
            key,
            validation_response_body(),
            nonce=NONCE,
            method="POST",
            path=VALIDATE_KEY_PATH,
            request_body='{"key":"é"}',
        )

        verify_response(
            _reply(
                envelope, method="POST", path=VALIDATE_KEY_PATH, request_body='{"key":"é"}'.encode()
            ),
            ResponseSigning(build_signing_key_set(key), require=True),
            NONCE,
            '{"key":"é"}'.encode(),
        )

    def test_a_flat_reply_dated_by_its_own_ts_verifies(self, key: MlDsaTestKey) -> None:
        body = {"ts": "2025-11-30T00:00:00.000Z", "valid": True, "code": "VALID"}
        envelope = build_signed_validation_response(
            key, body, nonce=NONCE, method="GET", path=QUICK_VALIDATE_PATH
        )

        verify_response(
            _reply(envelope, method="GET", path=QUICK_VALIDATE_PATH, request_body=None),
            ResponseSigning(build_signing_key_set(key), require=True),
            NONCE,
            None,
        )

    def test_created_follows_the_body_ts_so_a_dated_body_verifies(self, key: MlDsaTestKey) -> None:
        body = validation_response_body(ts=1_764_460_800)

        envelope = build_signed_validation_response(
            key, body, nonce=NONCE, method="GET", path=QUICK_VALIDATE_PATH
        )

        assert ";created=1764460800;" in json.loads(envelope)["meta"]["signed"]["signature_input"]

    def test_an_explicit_created_far_from_ts_is_refused(self, key: MlDsaTestKey) -> None:
        envelope = build_signed_validation_response(
            key,
            validation_response_body(ts=1_764_460_800),
            nonce=NONCE,
            method="GET",
            path=QUICK_VALIDATE_PATH,
            created=1_764_460_800 + 3600,
        )

        with pytest.raises(ResponseSignatureInvalidError, match="created"):
            verify_response(
                _reply(envelope, method="GET", path=QUICK_VALIDATE_PATH, request_body=None),
                ResponseSigning(build_signing_key_set(key), require=True),
                NONCE,
                None,
            )

    def test_the_whole_client_accepts_a_signed_reply(self, key: MlDsaTestKey) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            envelope = build_signed_validation_response(
                key,
                validation_response_body(
                    data={
                        "type": "licenses",
                        "id": DEFAULT_LICENSE_ID,
                        "attributes": {"key": "K", "status": "ACTIVE"},
                    }
                ),
                nonce=NONCE,
                method=request.method,
                path=request.url.path,
                request_body=request.content,
            )
            return httpx.Response(200, content=envelope.encode())

        client = TamgaClient(
            TamgaConfig(
                account_id=DEFAULT_ACCOUNT_ID,
                host="api.example.test",
                default_auth=LicenseAuth("K"),
                response_signing=ResponseSigning(
                    build_signing_key_set(key), require=True, nonce_factory=lambda: NONCE
                ),
                max_retries=0,
            ),
            transport=httpx.MockTransport(handler),
        )

        assert client.licenses.validate_by_key("K").meta.valid is True

    def test_the_whole_client_refuses_a_reply_signed_by_another_key(
        self, key: MlDsaTestKey
    ) -> None:
        impostor = MlDsaTestKey.generate()

        def handler(request: httpx.Request) -> httpx.Response:
            envelope = build_signed_validation_response(
                impostor,
                validation_response_body(),
                nonce=NONCE,
                method=request.method,
                path=request.url.path,
                request_body=request.content,
            )
            return httpx.Response(200, content=envelope.encode())

        client = TamgaClient(
            TamgaConfig(
                account_id=DEFAULT_ACCOUNT_ID,
                host="api.example.test",
                default_auth=LicenseAuth("K"),
                response_signing=ResponseSigning(
                    build_signing_key_set(key), require=True, nonce_factory=lambda: NONCE
                ),
                max_retries=0,
            ),
            transport=httpx.MockTransport(handler),
        )

        with pytest.raises(ResponseSignatureInvalidError):
            client.licenses.validate_by_key("K")

    @pytest.mark.parametrize(
        "mutate",
        ["nonce", "path", "method", "request_body", "status", "body", "other_key", "retired_key"],
    )
    def test_each_way_the_reply_can_be_wrong_is_refused(
        self, key: MlDsaTestKey, mutate: str
    ) -> None:
        request_body = b'{"key":"K"}'
        signer = MlDsaTestKey.generate() if mutate in {"other_key", "retired_key"} else key
        envelope = build_signed_validation_response(
            signer, validation_response_body(), nonce=NONCE, method="POST",
            path=VALIDATE_KEY_PATH, request_body=request_body,
        )  # fmt: skip
        key_set = (
            build_signing_key_set(key, signer)
            if mutate == "retired_key"
            else build_signing_key_set(key)
        )
        sent_nonce, path, method, sent_body = NONCE, VALIDATE_KEY_PATH, "POST", request_body
        if mutate == "nonce":
            sent_nonce = "a" * 32
        elif mutate == "path":
            path = QUICK_VALIDATE_PATH
        elif mutate == "method":
            method = "PUT"
        elif mutate == "request_body":
            sent_body = b'{"key":"OTHER"}'
        elif mutate == "body":
            signed = json.loads(envelope)
            signed["meta"]["signed"]["body"] = base64.b64encode(b'{"meta":{"valid":true}}').decode()
            envelope = json.dumps(signed)
        response = _reply(envelope, method=method, path=path, request_body=sent_body)
        if mutate == "status":
            response = httpx.Response(201, content=envelope.encode(), request=response.request)

        with pytest.raises(ResponseSignatureInvalidError):
            verify_response(response, ResponseSigning(key_set, require=True), sent_nonce, sent_body)

    def test_a_retired_signer_is_accepted_for_files_but_not_for_a_reply(
        self, key: MlDsaTestKey
    ) -> None:
        retired = MlDsaTestKey.generate()
        key_set = build_signing_key_set(key, retired)

        verified = LicenseFile.parse(build_license_file(retired)).verify_with_key_set(
            key_set, DEFAULT_LICENSE_KEY
        )
        assert verified.key.is_retired
        assert verified.key.kid == retired.kid
        assert build_license_file(key)  # the active key signs too

        envelope = build_signed_validation_response(
            retired, validation_response_body(), nonce=NONCE, method="GET", path=QUICK_VALIDATE_PATH
        )
        with pytest.raises(ResponseSignatureInvalidError, match="not active"):
            verify_response(
                _reply(envelope, method="GET", path=QUICK_VALIDATE_PATH, request_body=None),
                ResponseSigning(key_set, require=True),
                NONCE,
                None,
            )

    @pytest.mark.parametrize("nonce", ["", "short", "x" * 65, "has space " * 4, "é" * 20])
    def test_a_malformed_nonce_is_refused(self, key: MlDsaTestKey, nonce: str) -> None:
        with pytest.raises(ValueError, match="nonce"):
            build_signed_validation_response(
                key, validation_response_body(), nonce=nonce, method="GET", path=QUICK_VALIDATE_PATH
            )

    @pytest.mark.parametrize("path", ["", "licenses/x", "/v2/x", f"{QUICK_VALIDATE_PATH}?a=b"])
    def test_a_path_that_is_not_a_v1_path_without_a_query_is_refused(
        self, key: MlDsaTestKey, path: str
    ) -> None:
        with pytest.raises(ValueError, match="path"):
            build_signed_validation_response(
                key, validation_response_body(), nonce=NONCE, method="GET", path=path
            )

    def test_a_body_that_is_not_json_still_signs_and_is_refused_by_the_verifier(
        self, key: MlDsaTestKey
    ) -> None:
        envelope = build_signed_validation_response(
            key, b"not json", nonce=NONCE, method="GET", path=QUICK_VALIDATE_PATH
        )

        with pytest.raises(ResponseSignatureInvalidError, match="timestamp"):
            verify_response(
                _reply(envelope, method="GET", path=QUICK_VALIDATE_PATH, request_body=None),
                ResponseSigning(build_signing_key_set(key), require=True),
                NONCE,
                None,
            )


class TestKeySet:
    def test_holds_the_active_key_and_every_retired_one(self) -> None:
        current, older, oldest = (MlDsaTestKey.generate() for _ in range(3))

        key_set = build_signing_key_set(current, older, oldest)

        assert key_set.kids == (current.kid, older.kid, oldest.kid)
        statuses = {k.kid: (k.status, k.is_live) for k in key_set}
        assert statuses[current.kid] == ("active", True)
        assert statuses[older.kid] == ("retired", False)
        assert key_set.inconsistent_keys == ()

    def test_a_file_signed_before_the_rotation_still_verifies(self) -> None:
        old, new = MlDsaTestKey.generate(), MlDsaTestKey.generate()
        key_set = build_signing_key_set(new, old)

        for signer in (old, new):
            verified = LicenseFile.parse(
                build_license_file(signer, encrypted=True)
            ).verify_with_key_set(key_set, DEFAULT_LICENSE_KEY)
            assert verified.key.kid == signer.kid
            assert verified.claims.kid == signer.kid

    def test_the_public_key_pins_into_a_key_set_by_hand(self, key: MlDsaTestKey) -> None:
        pinned = SigningKeySet.from_public_keys([key.public_key_b64])

        pem = build_license_file(key)

        assert (
            LicenseFile.parse(pem).verify_with_key_set(pinned, DEFAULT_LICENSE_KEY).key.kid
            == key.kid
        )


def test_a_seeded_key_signs_files_the_verifier_accepts() -> None:
    seeded = MlDsaTestKey.from_seed(bytes(range(32)))

    pem = build_license_file(seeded, encrypted=True)

    assert (
        LicenseFile.parse(pem).verify(seeded.public_key_der, DEFAULT_LICENSE_KEY).id
        == DEFAULT_LICENSE_ID
    )


def test_the_machine_and_proof_payload_helpers_do_not_share_state(key: MlDsaTestKey) -> None:
    first = machine_payload(key)
    first["data"]["attributes"]["name"] = "mutated"

    assert machine_payload(key)["data"]["attributes"]["name"] == "test-machine"
    assert offline_proof_payload(key)["machine"] == {
        "id": DEFAULT_MACHINE_ID,
        "fingerprint": DEFAULT_FINGERPRINT,
    }


def test_the_readme_testing_example_runs() -> None:
    section = README.split("## Testing your integration", 1)[1].split("## Security notes", 1)[0]
    blocks = re.findall(r"```python\n(.*?)```", section, flags=re.S)
    assert len(blocks) == 1  # a section that lost its example would pass vacuously

    namespace: dict[str, Any] = {}
    exec(compile(blocks[0], "<readme>", "exec"), namespace)

    examples = [name for name in namespace if name.startswith("test_my_app")]
    assert len(examples) == 3
    for name in examples:
        namespace[name](MlDsaTestKey.generate())
