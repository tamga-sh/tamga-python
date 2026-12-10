"""Offline verification against a key set: the rotation defect, and its blast radius.

⚠️ Crypto-bearing — changes here require a mandatory security-reviewer pass.

The defect: a ``.lic`` or machine file signed *before* the account rotated its ML-DSA-87
signing key is authentic, but against the one current key it fails with exactly the error
a forgery produces. A paying customer with a valid file is refused, and the error sends
support at the wrong problem.

So the assertions that matter here are:

* signed by a retired key the set holds -> verifies, and says which key
* signed by any key the set does not hold -> ``InvalidSignature`` listing the kids that
  were tried; the file's own ``kid`` claim is unauthenticated, so it never picks the error
  and the payload is never decoded on that path

The wire format itself (what the server actually emits) is pinned by the vendored vectors in
``tests/fixtures/ml_dsa/`` (see ``test_ml_dsa_vectors.py``); the certificates here are self-signed
by throwaway keys, which is the right fixture for key-selection *policy*.
"""

from __future__ import annotations

import base64
import json
import os
from typing import Any

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from tamga.checkout.key_set import (
    NoUsableSigningKeyError,
    SigningKeyError,
    SigningKeySet,
)
from tamga.checkout.license_file import (
    ALG_ENCRYPTED,
    ALG_PLAIN,
    PEM_FOOTER,
    PEM_HEADER,
    LicenseFile,
    LicenseFileExpired,
    VerifiedLicenseFile,
)
from tamga.checkout.machine_file import MachineFile, MachineFileExpired, VerifiedMachineFile
from tamga.crypto.hkdf import derive_license_file_key
from tamga.crypto.ml_dsa import key_id
from tamga.errors import SchemeNotSupportedError
from tamga.models.policy import LicenseScheme
from tamga.models.signing_key import ACTIVE_STATUS, RETIRED_STATUS, SigningKey
from tests.ml_dsa_support import MlDsaPrivate, MlDsaPublic, generate_ml_dsa
from tests.test_machine_checkout import MACHINE_DATA, _make_plain_certificate

#: `now` inside every self-signed payload's validity window (`iat` 1767225600, no `exp` unless set).
FILE_NOW = 1767225600 + 60

LICENSE_ID = "018f2f3a-0000-7000-8000-000000000030"


def _published(public_key: MlDsaPublic) -> str:
    """A public key in the form the server publishes: standard base64 of the SPKI DER."""
    return public_key.spki_b64()


def _payload(kid: str, exp: int | None = None) -> dict[str, Any]:
    meta: dict[str, Any] = {"iat": 1767225600, "jti": "test-jti", "kid": kid}
    if exp is not None:
        meta["exp"] = exp
    return {
        "data": {
            "id": LICENSE_ID,
            "type": "licenses",
            "attributes": {
                "key": "TEST-LICENSE-KEY",
                "status": "ACTIVE",
                "product_id": "018f2f3a-0000-7000-8000-0000000000d1",
                "policy_id": "018f2f3a-0000-7000-8000-0000000000c1",
            },
        },
        "meta": meta,
    }


def _certificate(enc: str, sig: bytes, alg: str) -> str:
    cert = {
        "enc": enc,
        "sig": base64.b64encode(sig).decode("ascii"),
        "alg": alg,
    }
    body = base64.b64encode(json.dumps(cert).encode("utf-8")).decode("ascii")
    return f"{PEM_HEADER}\n{body}\n{PEM_FOOTER}"


def _plain_lic(private_key: MlDsaPrivate, payload: dict[str, Any]) -> LicenseFile:
    enc = base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
    # ⚠️ sign the base64 STRING bytes, never the decoded bytes.
    return LicenseFile.parse(
        _certificate(enc, private_key.sign_license_file(enc.encode("ascii")), ALG_PLAIN)
    )


def _encrypted_lic(
    private_key: MlDsaPrivate, payload: dict[str, Any], license_key: str
) -> LicenseFile:
    nonce = os.urandom(12)
    sealed = AESGCM(derive_license_file_key(license_key)).encrypt(
        nonce, json.dumps(payload).encode("utf-8"), None
    )
    enc = base64.b64encode(nonce + sealed).decode("ascii")
    return LicenseFile.parse(
        _certificate(enc, private_key.sign_license_file(enc.encode("ascii")), ALG_ENCRYPTED)
    )


@pytest.fixture
def rotated_account() -> dict[str, Any]:
    """An account that has rotated once: an active key and the retired one before it."""
    retired_private = generate_ml_dsa()[0]
    active_private = generate_ml_dsa()[0]
    retired_public = _published(retired_private.public())
    active_public = _published(active_private.public())
    return {
        "retired_private": retired_private,
        "active_private": active_private,
        "retired_public": retired_public,
        "active_public": active_public,
        "retired_kid": key_id(base64.b64decode(retired_public)),
        "active_kid": key_id(base64.b64decode(active_public)),
        "key_set": SigningKeySet(
            [
                SigningKey.ml_dsa_87(active_public, status=ACTIVE_STATUS),
                SigningKey.ml_dsa_87(retired_public, status=RETIRED_STATUS),
            ]
        ),
    }


class TestLicenseFileKeySetVerification:
    def test_a_file_signed_before_the_rotation_still_verifies(
        self, rotated_account: dict[str, Any]
    ) -> None:
        """The defect, stated as a passing test."""
        file = _plain_lic(
            rotated_account["retired_private"], _payload(rotated_account["retired_kid"])
        )

        verified = file.verify_with_key_set(rotated_account["key_set"])

        assert isinstance(verified, VerifiedLicenseFile)
        assert str(verified.license.id) == LICENSE_ID
        assert verified.claims.kid == rotated_account["retired_kid"]
        assert verified.key.kid == rotated_account["retired_kid"]
        assert verified.key.is_retired, "the caller must be able to see this file is stale"

    def test_a_file_signed_by_the_current_key_verifies_and_is_not_retired(
        self, rotated_account: dict[str, Any]
    ) -> None:
        file = _plain_lic(
            rotated_account["active_private"], _payload(rotated_account["active_kid"])
        )

        verified = file.verify_with_key_set(rotated_account["key_set"])

        assert verified.key.kid == rotated_account["active_kid"]
        assert not verified.key.is_retired

    @pytest.mark.parametrize("status", ["revoked", "", "Active"])
    def test_a_file_verifies_under_a_key_that_is_not_live(
        self, rotated_account: dict[str, Any], status: str
    ) -> None:
        """Liveness gates signed replies only; files accept every key in the set."""
        key_set = SigningKeySet(
            [SigningKey(kid="any", public_key=rotated_account["retired_public"], status=status)]
        )
        file = _plain_lic(
            rotated_account["retired_private"], _payload(rotated_account["retired_kid"])
        )

        assert not key_set.keys[0].is_live
        assert file.verify_with_key_set(key_set).key.kid == "any"

    def test_a_key_the_set_does_not_hold_is_a_signature_failure_naming_the_set(
        self, rotated_account: dict[str, Any]
    ) -> None:
        """A stale set and a forgery look the same; the message lists what was tried."""
        stale_set = SigningKeySet.from_public_keys([rotated_account["active_public"]])
        file = _plain_lic(
            rotated_account["retired_private"], _payload(rotated_account["retired_kid"])
        )

        with pytest.raises(InvalidSignature) as caught:
            file.verify_with_key_set(stale_set)

        assert rotated_account["active_kid"] in str(caught.value)
        assert rotated_account["retired_kid"] not in str(caught.value)

    def test_a_forgery_naming_a_key_in_the_set_is_still_a_signature_failure(
        self, rotated_account: dict[str, Any]
    ) -> None:
        """The other half: this one really is forged, and must not look like rotation."""
        attacker = generate_ml_dsa()[0]
        file = _plain_lic(attacker, _payload(rotated_account["active_kid"]))

        with pytest.raises(InvalidSignature):
            file.verify_with_key_set(rotated_account["key_set"])

    def test_a_tampered_payload_under_a_known_kid_is_a_signature_failure(
        self, rotated_account: dict[str, Any]
    ) -> None:
        signed = _plain_lic(
            rotated_account["active_private"], _payload(rotated_account["active_kid"])
        )
        tampered = LicenseFile(
            enc=base64.b64encode(
                json.dumps(_payload(rotated_account["active_kid"], exp=99999999999)).encode()
            ).decode("ascii"),
            sig=signed.sig,
            alg=signed.alg,
        )

        with pytest.raises(InvalidSignature):
            tampered.verify_with_key_set(rotated_account["key_set"])

    @pytest.mark.parametrize("claimed", ["", "0000000000000000", "held"])
    def test_the_unauthenticated_kid_claim_never_changes_the_verdict(
        self, rotated_account: dict[str, Any], claimed: str
    ) -> None:
        """An attacker writes the claim, so it cannot steer which error is raised."""
        kid = rotated_account["active_kid"] if claimed == "held" else claimed
        file = _plain_lic(generate_ml_dsa()[0], _payload(kid))

        with pytest.raises(InvalidSignature) as caught:
            file.verify_with_key_set(rotated_account["key_set"])

        assert "tried:" in str(caught.value)

    def test_an_empty_key_set_says_so_before_looking_at_the_file(
        self, rotated_account: dict[str, Any]
    ) -> None:
        file = _plain_lic(
            rotated_account["active_private"], _payload(rotated_account["active_kid"])
        )

        with pytest.raises(NoUsableSigningKeyError) as caught:
            file.verify_with_key_set(SigningKeySet())

        assert caught.value.available == ()
        assert "empty" in str(caught.value)

    def test_a_set_of_only_unusable_keys_is_reported_as_such(
        self, rotated_account: dict[str, Any]
    ) -> None:
        unusable = SigningKeySet(
            [
                SigningKey(kid="future-alg", public_key="AAAA", algorithm="rsa2048"),
                SigningKey(kid="undecodable", public_key="not base64!!"),
            ]
        )
        file = _plain_lic(
            rotated_account["active_private"], _payload(rotated_account["active_kid"])
        )

        with pytest.raises(NoUsableSigningKeyError) as caught:
            file.verify_with_key_set(unusable)

        assert caught.value.available == ("future-alg", "undecodable")

    def test_an_encrypted_file_verifies_against_the_key_set(
        self, rotated_account: dict[str, Any], sample_license_key: str
    ) -> None:
        file = _encrypted_lic(
            rotated_account["retired_private"],
            _payload(rotated_account["retired_kid"]),
            sample_license_key,
        )

        verified = file.verify_with_key_set(rotated_account["key_set"], sample_license_key)

        assert verified.key.kid == rotated_account["retired_kid"]
        assert str(verified.license.id) == LICENSE_ID

    @pytest.mark.parametrize("with_key", [True, False], ids=["license_key", "no_license_key"])
    def test_an_encrypted_file_under_a_stale_set_is_never_decrypted(
        self,
        rotated_account: dict[str, Any],
        sample_license_key: str,
        monkeypatch: pytest.MonkeyPatch,
        with_key: bool,
    ) -> None:
        """Holding the licence key must not make the unauthenticated payload readable."""

        def _forbidden(self: LicenseFile, license_key: str | None) -> bytes:
            raise AssertionError("the payload was decoded before any key verified it")

        monkeypatch.setattr(LicenseFile, "_decode_payload", _forbidden)
        stale_set = SigningKeySet.from_public_keys([rotated_account["active_public"]])
        file = _encrypted_lic(
            rotated_account["retired_private"],
            _payload(rotated_account["retired_kid"]),
            sample_license_key,
        )

        with pytest.raises(InvalidSignature):
            file.verify_with_key_set(stale_set, sample_license_key if with_key else None)

    def test_expiry_is_still_enforced_on_the_key_set_path(
        self, rotated_account: dict[str, Any]
    ) -> None:
        """Selecting a key must not become a way around the signed `exp`."""
        file = _plain_lic(
            rotated_account["active_private"],
            _payload(rotated_account["active_kid"], exp=1767225600),
        )

        with pytest.raises(LicenseFileExpired):
            file.verify_with_key_set(rotated_account["key_set"], now=1767229200)

    def test_a_mislabelled_key_still_verifies_its_own_files(
        self, rotated_account: dict[str, Any]
    ) -> None:
        """Selection is by signature, so a wrong published `kid` costs nothing."""
        mislabelled = SigningKeySet(
            [SigningKey(kid="0000000000000000", public_key=rotated_account["active_public"])]
        )
        file = _plain_lic(
            rotated_account["active_private"], _payload(rotated_account["active_kid"])
        )

        verified = file.verify_with_key_set(mislabelled)

        assert verified.key.kid == "0000000000000000"
        assert mislabelled.inconsistent_keys == mislabelled.keys

    def test_the_payload_is_not_read_when_no_key_verifies(
        self, rotated_account: dict[str, Any], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The ordering invariant this package is built on, asserted rather than described."""

        def _forbidden(self: LicenseFile, license_key: str | None) -> bytes:
            raise AssertionError("the payload was decoded before any key verified it")

        monkeypatch.setattr(LicenseFile, "_decode_payload", _forbidden)
        file = _plain_lic(generate_ml_dsa()[0], _payload(rotated_account["active_kid"]))

        with pytest.raises(InvalidSignature):
            file.verify_with_key_set(rotated_account["key_set"])

    def test_the_key_set_failure_stays_inside_the_documented_value_error_contract(
        self,
    ) -> None:
        """A caller written as the documented `except (ValueError, LicenseFileExpired):`
        must keep catching every rejection."""
        assert issubclass(NoUsableSigningKeyError, SigningKeyError)
        assert issubclass(NoUsableSigningKeyError, ValueError)


def _machine_payload(kid: str, exp: int | None = None) -> dict[str, Any]:
    payload: dict[str, Any] = json.loads(json.dumps(MACHINE_DATA))
    payload["meta"] = {"iat": 1767225600, "jti": "test-jti-m", "kid": kid}
    if exp is not None:
        payload["meta"]["exp"] = exp
    return payload


def _machine_file(private_key: MlDsaPrivate, kid: str, exp: int | None = None) -> MachineFile:
    return MachineFile.parse(_make_plain_certificate(private_key, _machine_payload(kid, exp)))


class TestMachineFileKeySetVerification:
    def test_a_file_verifies_against_a_set_holding_its_key(
        self, rotated_account: dict[str, Any]
    ) -> None:
        file = _machine_file(rotated_account["active_private"], rotated_account["active_kid"])

        verified = file.verify_with_key_set(rotated_account["key_set"], now=FILE_NOW)

        assert isinstance(verified, VerifiedMachineFile)
        assert verified.key.kid == rotated_account["active_kid"]
        assert verified.claims.kid == rotated_account["active_kid"]
        assert str(verified.machine.id) == MACHINE_DATA["data"]["id"]
        assert not verified.key.is_retired

    def test_a_file_verifies_under_a_retired_key_after_a_rotation(
        self, rotated_account: dict[str, Any]
    ) -> None:
        file = _machine_file(rotated_account["retired_private"], rotated_account["retired_kid"])

        verified = file.verify_with_key_set(rotated_account["key_set"], now=FILE_NOW)

        assert verified.key.kid == rotated_account["retired_kid"]
        assert verified.key.is_retired

    def test_an_encrypted_file_verifies_against_a_key_set(
        self, rotated_account: dict[str, Any], sample_license_key: str, sample_fingerprint: str
    ) -> None:
        from tests.test_machine_checkout import _make_encrypted_certificate

        cert = _make_encrypted_certificate(
            rotated_account["active_private"],
            _machine_payload(rotated_account["active_kid"]),
            sample_license_key,
            sample_fingerprint,
        )

        verified = MachineFile.parse(cert).verify_with_key_set(
            rotated_account["key_set"],
            license_key=sample_license_key,
            fingerprint=sample_fingerprint,
            now=FILE_NOW,
        )

        assert verified.key.kid == rotated_account["active_kid"]

    def test_a_stale_key_set_is_a_signature_failure_naming_the_set(
        self, rotated_account: dict[str, Any]
    ) -> None:
        file = _machine_file(rotated_account["retired_private"], rotated_account["retired_kid"])
        stale = SigningKeySet.from_public_keys([rotated_account["active_public"]])

        with pytest.raises(InvalidSignature) as caught:
            file.verify_with_key_set(stale, now=FILE_NOW)

        assert rotated_account["active_kid"] in str(caught.value)
        assert rotated_account["retired_kid"] not in str(caught.value)

    @pytest.mark.parametrize(
        "raw_scheme",
        [
            "ED25519_SIGN",
            "RSA_2048_PKCS1_SIGN",
            "ECDSA_P256_SIGN",
            "ECDSA_P384_SIGN",
            "RSA_2048_JWT_RS256",
        ],
    )
    def test_a_scheme_other_than_ml_dsa_87_is_refused_rather_than_mis_answered(
        self, rotated_account: dict[str, Any], raw_scheme: str
    ) -> None:
        file = _machine_file(rotated_account["active_private"], rotated_account["active_kid"])

        with pytest.raises(SchemeNotSupportedError) as caught:
            file.verify_with_key_set(
                rotated_account["key_set"], LicenseScheme(raw_scheme), now=FILE_NOW
            )

        assert caught.value.code == "SCHEME_NOT_SUPPORTED"

    def test_an_expired_file_still_expires(self, rotated_account: dict[str, Any]) -> None:
        file = _machine_file(
            rotated_account["active_private"], rotated_account["active_kid"], exp=1767225600 + 30
        )

        with pytest.raises(MachineFileExpired):
            file.verify_with_key_set(rotated_account["key_set"], now=FILE_NOW + 3600)

    def test_a_forged_machine_file_naming_a_held_key_is_a_signature_failure(
        self, rotated_account: dict[str, Any]
    ) -> None:
        file = _machine_file(rotated_account["active_private"], rotated_account["active_kid"])
        tampered = MachineFile(enc=file.enc + "AA", sig=file.sig, alg=file.alg)

        with pytest.raises(InvalidSignature):
            tampered.verify_with_key_set(rotated_account["key_set"], now=FILE_NOW)

    def test_the_payload_is_not_read_when_no_key_verifies(
        self,
        rotated_account: dict[str, Any],
        sample_license_key: str,
        sample_fingerprint: str,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        from tests.test_machine_checkout import _make_encrypted_certificate

        def _forbidden(self: MachineFile, *args: object) -> bytes:
            raise AssertionError("the payload was decoded before any key verified it")

        monkeypatch.setattr(MachineFile, "_decode_payload", _forbidden)
        monkeypatch.setattr(MachineFile, "_decrypt", _forbidden)
        stale = SigningKeySet.from_public_keys([rotated_account["active_public"]])
        cert = _make_encrypted_certificate(
            rotated_account["retired_private"],
            _machine_payload(rotated_account["retired_kid"]),
            sample_license_key,
            sample_fingerprint,
        )

        with pytest.raises(InvalidSignature):
            MachineFile.parse(cert).verify_with_key_set(
                stale,
                license_key=sample_license_key,
                fingerprint=sample_fingerprint,
                now=FILE_NOW,
            )
