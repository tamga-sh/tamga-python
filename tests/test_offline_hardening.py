"""2026-11 hardening, offline half: lossless models, verify options, pair helper (B1, B3, B4).

Every certificate here is self-signed by a throwaway key. That is the right kind of
fixture for *post-authentication* policy (what an application chooses to accept once a
signature has passed); it proves nothing about the wire format, which is why the
server-produced machine-file fixtures stay in ``test_machine_file_fixtures.py``.
"""

from __future__ import annotations

import base64
import json
import os
from typing import Any
from uuid import UUID

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from tamga.checkout import (
    EncryptionRequired,
    EntitlementsMissing,
    EntitlementsUnavailable,
    ExpiryRequired,
    FileNotYetValid,
    FingerprintMismatch,
    LicenseExpired,
    LicenseFile,
    LicenseKeyMismatch,
    LicenseMismatch,
    LicenseSuspended,
    LicenseVerifyOptions,
    MachineFile,
    MachineVerifyOptions,
    PolicyMismatch,
    ProductMismatch,
    SigningKeySet,
    verify_license_and_machine,
)
from tamga.checkout.license_file import ALG_ENCRYPTED, ALG_PLAIN, LicenseFileExpired
from tamga.checkout.license_file import PEM_FOOTER as LIC_FOOTER
from tamga.checkout.license_file import PEM_HEADER as LIC_HEADER
from tamga.checkout.machine_file import PEM_FOOTER as MACH_FOOTER
from tamga.checkout.machine_file import PEM_HEADER as MACH_HEADER
from tamga.crypto.hkdf import derive_license_file_key, derive_machine_file_key
from tamga.errors import SchemeNotSupportedError
from tamga.models.policy import LicenseScheme
from tests.ml_dsa_support import MlDsaPrivate, generate_ml_dsa

NOW = 1_800_000_000
LICENSE_ID = "018f2f3a-0000-7000-8000-0000000000b1"
PRODUCT = "018f2f3a-0000-7000-8000-0000000000d1"
OTHER_PRODUCT = "018f2f3a-0000-7000-8000-0000000000d2"
POLICY = "018f2f3a-0000-7000-8000-0000000000c1"
OTHER_POLICY = "018f2f3a-0000-7000-8000-0000000000c2"
MACHINE_ID = "018f2f3a-0000-7000-8000-0000000000e1"
FINGERPRINT = "fp-test-0001"
LICENSE_KEY = "TEST-LICENSE-KEY-0000-1111-2222-3333"
OWNER = "018f2f3a-0000-7000-8000-0000000000f1"


def _license_payload(
    *,
    exp: int | None = NOW + 3600,
    iat: int = NOW - 10,
    attributes: dict[str, Any] | None = None,
    kid: str = "kid-test",
) -> dict[str, Any]:
    attrs: dict[str, Any] = {
        "key": LICENSE_KEY,
        "status": "ACTIVE",
        "scheme": "ML_DSA_87_SIGN",
        "product_id": PRODUCT,
        "policy_id": POLICY,
        "owner_id": OWNER,
        "group_id": None,
        "environment_id": None,
        "max_machines": 3,
        "max_cores": 8,
        "max_memory": 1024,
        "max_disk": 2048,
        "max_processes": 4,
        "suspended": False,
        "expiry": "2030-01-01T00:00:00.000Z",
        "entitlements": ["alpha", "beta"],
        "metadata": {"tier": "gold"},
    }
    attrs.update(attributes or {})
    meta: dict[str, Any] = {"iat": iat, "jti": "jti-1", "kid": kid}
    if exp is not None:
        meta["exp"] = exp
    return {"data": {"id": LICENSE_ID, "type": "licenses", "attributes": attrs}, "meta": meta}


def _machine_payload(
    *,
    exp: int | None = NOW + 3600,
    iat: int = NOW - 10,
    attributes: dict[str, Any] | None = None,
    kid: str = "kid-test",
) -> dict[str, Any]:
    attrs: dict[str, Any] = {
        "license_id": LICENSE_ID,
        "policy_id": POLICY,
        "owner_id": OWNER,
        "group_id": None,
        "environment_id": None,
        "fingerprint": FINGERPRINT,
        "heartbeat_status": "ALIVE",
        "name": "box",
    }
    attrs.update(attributes or {})
    meta: dict[str, Any] = {"iat": iat, "jti": "jti-2", "kid": kid}
    if exp is not None:
        meta["exp"] = exp
    return {"data": {"id": MACHINE_ID, "type": "machines", "attributes": attrs}, "meta": meta}


def _pem(header: str, footer: str, enc: str, sig: bytes, alg: str) -> str:
    cert = {"enc": enc, "sig": base64.b64encode(sig).decode(), "alg": alg}
    body = base64.b64encode(json.dumps(cert).encode()).decode()
    return f"{header}\n{body}\n{footer}"


def _lic(private: MlDsaPrivate, payload: dict[str, Any], *, encrypted: bool) -> str:
    raw = json.dumps(payload).encode()
    if encrypted:
        nonce = os.urandom(12)
        raw = nonce + AESGCM(derive_license_file_key(LICENSE_KEY)).encrypt(nonce, raw, None)
    enc = base64.b64encode(raw).decode()
    alg = ALG_ENCRYPTED if encrypted else ALG_PLAIN
    return _pem(LIC_HEADER, LIC_FOOTER, enc, private.sign_license_file(enc.encode()), alg)


def _mach(private: MlDsaPrivate, payload: dict[str, Any], *, encrypted: bool) -> str:
    raw = json.dumps(payload).encode()
    if encrypted:
        nonce = os.urandom(12)
        sealed = AESGCM(derive_machine_file_key(LICENSE_KEY, FINGERPRINT)).encrypt(nonce, raw, None)
        enc = f"{base64.b64encode(nonce).decode()}.{base64.b64encode(sealed).decode()}"
        alg = "aes-256-gcm+ml-dsa-87"
    else:
        enc = base64.b64encode(raw).decode()
        alg = "base64+ml-dsa-87"
    return _pem(MACH_HEADER, MACH_FOOTER, enc, private.sign_machine_file(enc.encode()), alg)


@pytest.fixture
def private() -> MlDsaPrivate:
    return generate_ml_dsa()[0]


@pytest.fixture
def public(private: MlDsaPrivate) -> bytes:
    return private.public().spki_der()


def _verify_lic(
    private: MlDsaPrivate,
    payload: dict[str, Any],
    *,
    encrypted: bool = False,
    options: LicenseVerifyOptions | None = None,
    license_key: str | None = LICENSE_KEY,
    now: int = NOW,
) -> Any:
    cert = _lic(private, payload, encrypted=encrypted)
    return LicenseFile.parse(cert).verify(
        private.public().spki_der(), license_key, now, options=options
    )


# ----------------------------------------------------------------------------- B1


def test_verified_license_exposes_every_signed_id_and_limit(
    private: MlDsaPrivate,
) -> None:
    lic = _verify_lic(private, _license_payload())

    assert lic.product_id == UUID(PRODUCT)
    assert lic.policy_id == UUID(POLICY)
    assert lic.owner_id == UUID(OWNER)
    assert lic.group_id is None
    assert lic.environment_id is None
    assert (lic.max_machines, lic.max_cores, lic.max_memory, lic.max_disk, lic.max_processes) == (
        3,
        8,
        1024,
        2048,
        4,
    )
    assert lic.entitlements == ["alpha", "beta"]


def test_verified_license_keeps_the_raw_signed_payload(
    private: MlDsaPrivate,
) -> None:
    payload = _license_payload()
    payload["data"]["attributes"]["a_future_signed_field"] = {"x": 1}

    lic = _verify_lic(private, payload)

    assert lic.raw == payload
    assert lic.raw["data"]["attributes"]["a_future_signed_field"] == {"x": 1}


def test_entitlements_are_none_when_an_older_server_omitted_them(
    private: MlDsaPrivate,
) -> None:
    payload = _license_payload()
    del payload["data"]["attributes"]["entitlements"]

    assert _verify_lic(private, payload).entitlements is None


@pytest.mark.parametrize("missing", ["product_id", "policy_id"])
def test_a_license_file_without_its_signed_ids_is_a_payload_error(
    private: MlDsaPrivate, missing: str
) -> None:
    payload = _license_payload()
    del payload["data"]["attributes"][missing]

    with pytest.raises(ValueError, match=missing):
        _verify_lic(private, payload)


def test_verified_machine_exposes_ids_and_raw_payload(
    private: MlDsaPrivate,
) -> None:
    payload = _machine_payload()
    cert = _mach(private, payload, encrypted=False)

    machine = MachineFile.parse(cert).verify(
        private.public().spki_der(),
        LicenseScheme.ML_DSA_87_SIGN,
        fingerprint=FINGERPRINT,
        now=NOW,
    )

    assert machine.license_id == UUID(LICENSE_ID)
    assert machine.policy_id == UUID(POLICY)
    assert machine.owner_id == UUID(OWNER)
    assert machine.group_id is None
    assert machine.environment_id is None
    assert machine.raw == payload


@pytest.mark.parametrize("missing", ["license_id", "policy_id"])
@pytest.mark.parametrize("entry", ["verify", "verify_with_claims", "verify_with_key_set"])
def test_every_stand_alone_machine_verify_requires_the_signed_ids(
    private: MlDsaPrivate, missing: str, entry: str
) -> None:
    # TODO-MACH-IDS resolved: `license_id` and `policy_id` are required on every verified
    # .mach at every entry point. Absent is a payload error, never a pass.
    payload = _machine_payload()
    del payload["data"]["attributes"][missing]
    machine_file = MachineFile.parse(_mach(private, payload, encrypted=False))
    public = private.public().spki_der()
    key_set = SigningKeySet.from_public_keys([base64.b64encode(public).decode()])

    with pytest.raises(ValueError, match=f"{missing}.*missing"):
        if entry == "verify_with_key_set":
            machine_file.verify_with_key_set(key_set, LicenseScheme.ML_DSA_87_SIGN, now=NOW)
        else:
            getattr(machine_file, entry)(public, LicenseScheme.ML_DSA_87_SIGN, now=NOW)


@pytest.mark.parametrize("missing", ["license_id", "policy_id"])
def test_an_encrypted_machine_file_without_the_ids_is_refused_too(
    private: MlDsaPrivate, missing: str
) -> None:
    payload = _machine_payload()
    del payload["data"]["attributes"][missing]
    cert = _mach(private, payload, encrypted=True)

    with pytest.raises(ValueError, match=missing):
        MachineFile.parse(cert).verify(
            private.public().spki_der(),
            LicenseScheme.ML_DSA_87_SIGN,
            license_key=LICENSE_KEY,
            fingerprint=FINGERPRINT,
            now=NOW,
        )


@pytest.mark.parametrize(
    ("missing", "options"),
    [
        ("license_id", MachineVerifyOptions(expected_license_id=LICENSE_ID)),
        ("policy_id", MachineVerifyOptions(expected_policy_ids=[POLICY])),
    ],
)
def test_an_expectation_makes_the_matching_machine_id_required(
    private: MlDsaPrivate, missing: str, options: MachineVerifyOptions
) -> None:
    payload = _machine_payload()
    del payload["data"]["attributes"][missing]
    cert = _mach(private, payload, encrypted=False)

    with pytest.raises(ValueError, match=f"{missing}.*missing"):
        MachineFile.parse(cert).verify(
            private.public().spki_der(),
            LicenseScheme.ML_DSA_87_SIGN,
            now=NOW,
            options=options,
        )


@pytest.mark.parametrize("field", ["license_id", "policy_id"])
def test_a_malformed_machine_id_is_always_a_payload_error(
    private: MlDsaPrivate, field: str
) -> None:
    payload = _machine_payload(attributes={field: "not-a-uuid"})
    cert = _mach(private, payload, encrypted=False)

    with pytest.raises(ValueError, match=field):
        MachineFile.parse(cert).verify(
            private.public().spki_der(), LicenseScheme.ML_DSA_87_SIGN, now=NOW
        )


@pytest.mark.parametrize("missing", ["license_id", "policy_id"])
def test_the_pair_helper_requires_the_machine_ids(private: MlDsaPrivate, missing: str) -> None:
    key_set = SigningKeySet.from_public_keys(
        [base64.b64encode(private.public().spki_der()).decode()]
    )
    mach = _machine_payload()
    del mach["data"]["attributes"][missing]

    with pytest.raises(ValueError, match=missing):
        _pair(private, key_set, mach=mach)


def test_the_key_set_result_exposes_the_raw_payload(private: MlDsaPrivate) -> None:
    pk = base64.b64encode(private.public().spki_der()).decode()
    payload = _license_payload()
    cert = _lic(private, payload, encrypted=False)

    verified = LicenseFile.parse(cert).verify_with_key_set(
        SigningKeySet.from_public_keys([pk]), LICENSE_KEY, NOW
    )

    assert verified.raw_payload == payload


def test_a_resource_repr_never_prints_the_license_key(private: MlDsaPrivate) -> None:
    lic = _verify_lic(private, _license_payload())

    assert LICENSE_KEY not in repr(lic)
    assert LICENSE_KEY not in str(lic)


def test_the_certificate_repr_does_not_print_the_enc_payload(
    private: MlDsaPrivate,
) -> None:
    # A plain file's `enc` is base64 of a payload that contains the licence key.
    cert = _lic(private, _license_payload(), encrypted=False)
    parsed = LicenseFile.parse(cert)

    assert parsed.enc not in repr(parsed)
    assert LICENSE_KEY not in repr(parsed)


# ----------------------------------------------------------------------------- B3


def test_expected_product_id_passes_and_fails(private: MlDsaPrivate) -> None:
    _verify_lic(
        private, _license_payload(), options=LicenseVerifyOptions(expected_product_id=PRODUCT)
    )
    _verify_lic(
        private,
        _license_payload(),
        options=LicenseVerifyOptions(expected_product_id=UUID(PRODUCT)),
    )

    with pytest.raises(ProductMismatch) as caught:
        _verify_lic(
            private,
            _license_payload(),
            options=LicenseVerifyOptions(expected_product_id=OTHER_PRODUCT),
        )
    assert caught.value.code == "PRODUCT_MISMATCH"
    assert isinstance(caught.value, ValueError)
    assert PRODUCT not in str(caught.value)  # an error before the payload is trusted stays terse


def test_expected_policy_ids_passes_and_fails(private: MlDsaPrivate) -> None:
    _verify_lic(
        private, _license_payload(), options=LicenseVerifyOptions(expected_policy_ids=[POLICY])
    )

    with pytest.raises(PolicyMismatch) as caught:
        _verify_lic(
            private,
            _license_payload(),
            options=LicenseVerifyOptions(expected_policy_ids=[OTHER_POLICY]),
        )
    assert caught.value.code == "POLICY_MISMATCH"


def test_require_encrypted_passes_for_encrypted_and_fails_for_plain(
    private: MlDsaPrivate,
) -> None:
    opts = LicenseVerifyOptions(require_encrypted=True)
    _verify_lic(private, _license_payload(), encrypted=True, options=opts)

    with pytest.raises(EncryptionRequired) as caught:
        _verify_lic(private, _license_payload(), encrypted=False, options=opts)
    assert caught.value.code == "ENCRYPTION_REQUIRED"


def test_require_expiry_passes_with_exp_and_fails_without(
    private: MlDsaPrivate,
) -> None:
    opts = LicenseVerifyOptions(require_expiry=True)
    _verify_lic(private, _license_payload(exp=NOW + 100), options=opts)

    with pytest.raises(ExpiryRequired) as caught:
        _verify_lic(private, _license_payload(exp=None), options=opts)
    assert caught.value.code == "EXPIRY_REQUIRED"


def test_a_file_without_exp_is_accepted_by_default(private: MlDsaPrivate) -> None:
    _verify_lic(private, _license_payload(exp=None))


def test_suspended_license_is_refused_and_the_error_carries_the_verified_license(
    private: MlDsaPrivate,
) -> None:
    payload = _license_payload(attributes={"suspended": True})

    with pytest.raises(LicenseSuspended) as caught:
        _verify_lic(private, payload)

    assert caught.value.code == "LICENSE_SUSPENDED"
    assert caught.value.license.product_id == UUID(PRODUCT)
    assert caught.value.license.max_machines == 3
    assert caught.value.claims.jti == "jti-1"


def test_expired_license_is_refused_and_the_error_carries_the_verified_license(
    private: MlDsaPrivate,
) -> None:
    payload = _license_payload(attributes={"expiry": "2026-01-01T00:00:00.000Z"})

    with pytest.raises(LicenseExpired) as caught:
        _verify_lic(private, payload)

    assert caught.value.code == "LICENSE_EXPIRED"
    assert caught.value.license.max_cores == 8
    assert caught.value.claims.kid == "kid-test"


def test_license_expiry_has_a_sixty_second_skew_tolerance(
    private: MlDsaPrivate,
) -> None:
    # 2030-01-01T00:00:00Z
    expiry_ts = 1_893_456_000
    payload = _license_payload(attributes={"expiry": "2030-01-01T00:00:00Z"}, exp=None)

    _verify_lic(private, payload, now=expiry_ts + 60)
    with pytest.raises(LicenseExpired):
        _verify_lic(private, payload, now=expiry_ts + 61)


def test_license_state_is_not_enforced_when_the_caller_opts_out(
    private: MlDsaPrivate,
) -> None:
    payload = _license_payload(attributes={"suspended": True, "expiry": "2020-01-01T00:00:00Z"})

    lic = _verify_lic(private, payload, options=LicenseVerifyOptions(enforce_license_state=False))

    assert lic.attributes["suspended"] is True


def test_a_null_expiry_never_expires_the_license(private: MlDsaPrivate) -> None:
    _verify_lic(private, _license_payload(attributes={"expiry": None}))


@pytest.mark.parametrize("bad", ["not a date", 12345])
def test_a_malformed_expiry_is_a_payload_error(private: MlDsaPrivate, bad: object) -> None:
    with pytest.raises(ValueError, match="expiry"):
        _verify_lic(private, _license_payload(attributes={"expiry": bad}))


def test_required_entitlements_pass_and_report_what_is_missing(
    private: MlDsaPrivate,
) -> None:
    _verify_lic(
        private,
        _license_payload(),
        options=LicenseVerifyOptions(required_entitlements=["alpha"]),
    )

    with pytest.raises(EntitlementsMissing) as caught:
        _verify_lic(
            private,
            _license_payload(),
            options=LicenseVerifyOptions(required_entitlements=["alpha", "gamma", "delta"]),
        )
    assert caught.value.code == "ENTITLEMENTS_MISSING"
    assert caught.value.missing == ("delta", "gamma")


def test_required_entitlements_fail_closed_when_the_list_is_absent(
    private: MlDsaPrivate,
) -> None:
    payload = _license_payload()
    del payload["data"]["attributes"]["entitlements"]

    with pytest.raises(EntitlementsUnavailable) as caught:
        _verify_lic(private, payload, options=LicenseVerifyOptions(required_entitlements=["alpha"]))
    assert caught.value.code == "ENTITLEMENTS_UNAVAILABLE"


def test_a_plain_license_with_the_wrong_key_is_refused(
    private: MlDsaPrivate,
) -> None:
    with pytest.raises(LicenseKeyMismatch) as caught:
        _verify_lic(private, _license_payload(), license_key="SOME-OTHER-KEY")

    assert caught.value.code == "LICENSE_KEY_MISMATCH"
    assert LICENSE_KEY not in str(caught.value)
    assert "SOME-OTHER-KEY" not in str(caught.value)


def test_a_plain_license_with_no_key_supplied_skips_the_key_compare(
    private: MlDsaPrivate,
) -> None:
    _verify_lic(private, _license_payload(), license_key=None)


def test_a_plain_license_whose_embedded_key_is_null_skips_the_key_compare(
    private: MlDsaPrivate,
) -> None:
    _verify_lic(private, _license_payload(attributes={"key": None}), license_key="anything")


def test_an_issued_in_the_future_license_is_not_yet_valid(
    private: MlDsaPrivate,
) -> None:
    with pytest.raises(FileNotYetValid) as caught:
        _verify_lic(private, _license_payload(iat=NOW + 61))

    assert caught.value.code == "FILE_NOT_YET_VALID"
    _verify_lic(private, _license_payload(iat=NOW + 60))


def test_the_file_exp_error_now_carries_the_verified_license_and_claims(
    private: MlDsaPrivate,
) -> None:
    with pytest.raises(LicenseFileExpired) as caught:
        _verify_lic(private, _license_payload(exp=NOW - 1000))

    assert caught.value.license.product_id == UUID(PRODUCT)
    assert caught.value.claims.exp == NOW - 1000


def test_checks_run_in_the_documented_order(private: MlDsaPrivate) -> None:
    """Encryption (2), key compare (5), product/policy (6), exp (7), state (8)."""
    payload = _license_payload(
        exp=NOW - 1000, attributes={"suspended": True, "product_id": OTHER_PRODUCT}
    )
    opts = LicenseVerifyOptions(expected_product_id=PRODUCT, require_encrypted=True)

    with pytest.raises(EncryptionRequired):
        _verify_lic(private, payload, options=opts, license_key="wrong")
    opts = LicenseVerifyOptions(expected_product_id=PRODUCT)
    with pytest.raises(LicenseKeyMismatch):
        _verify_lic(private, payload, options=opts, license_key="wrong")
    with pytest.raises(ProductMismatch):  # before exp and state, which would carry the licence
        _verify_lic(private, payload, options=opts)
    payload["data"]["attributes"]["product_id"] = PRODUCT
    with pytest.raises(LicenseFileExpired):
        _verify_lic(private, payload, options=opts)
    payload["meta"]["exp"] = NOW + 100
    with pytest.raises(LicenseSuspended):
        _verify_lic(private, payload, options=opts)


def test_a_bad_signature_is_reported_before_any_option(private: MlDsaPrivate) -> None:
    cert = _lic(private, _license_payload(), encrypted=False)
    other = generate_ml_dsa()[0].public().spki_der()

    with pytest.raises(InvalidSignature):
        LicenseFile.parse(cert).verify(
            other, LICENSE_KEY, NOW, options=LicenseVerifyOptions(require_encrypted=True)
        )


# ----------------------------------------------------------------------------- B4


def _verify_mach(
    private: MlDsaPrivate,
    payload: dict[str, Any],
    *,
    encrypted: bool = False,
    fingerprint: str | None = FINGERPRINT,
    options: MachineVerifyOptions | None = None,
    now: int = NOW,
) -> Any:
    cert = _mach(private, payload, encrypted=encrypted)
    return MachineFile.parse(cert).verify(
        private.public().spki_der(),
        LicenseScheme.ML_DSA_87_SIGN,
        license_key=LICENSE_KEY if encrypted else None,
        fingerprint=fingerprint,
        now=now,
        options=options,
    )


def test_a_plain_machine_file_checked_with_another_fingerprint_is_refused(
    private: MlDsaPrivate,
) -> None:
    with pytest.raises(FingerprintMismatch) as caught:
        _verify_mach(private, _machine_payload(), fingerprint="FP-B")

    assert caught.value.code == "FINGERPRINT_MISMATCH"
    assert FINGERPRINT not in str(caught.value)


def test_a_plain_machine_file_without_a_supplied_fingerprint_skips_the_compare(
    private: MlDsaPrivate,
) -> None:
    _verify_mach(private, _machine_payload(), fingerprint=None)


def test_an_encrypted_machine_file_also_compares_the_fingerprint(
    private: MlDsaPrivate,
) -> None:
    machine = _verify_mach(private, _machine_payload(), encrypted=True)

    assert machine.fingerprint == FINGERPRINT


def test_machine_require_encrypted(private: MlDsaPrivate) -> None:
    opts = MachineVerifyOptions(require_encrypted=True)
    _verify_mach(private, _machine_payload(), encrypted=True, options=opts)

    with pytest.raises(EncryptionRequired):
        _verify_mach(private, _machine_payload(), options=opts)


def test_machine_require_expiry(private: MlDsaPrivate) -> None:
    opts = MachineVerifyOptions(require_expiry=True)
    _verify_mach(private, _machine_payload(), options=opts)

    with pytest.raises(ExpiryRequired):
        _verify_mach(private, _machine_payload(exp=None), options=opts)


def test_machine_expected_license_and_policy(private: MlDsaPrivate) -> None:
    _verify_mach(
        private,
        _machine_payload(),
        options=MachineVerifyOptions(expected_license_id=LICENSE_ID, expected_policy_ids=[POLICY]),
    )

    with pytest.raises(LicenseMismatch) as caught:
        _verify_mach(
            private,
            _machine_payload(),
            options=MachineVerifyOptions(expected_license_id=OTHER_PRODUCT),
        )
    assert caught.value.code == "LICENSE_MISMATCH"
    with pytest.raises(PolicyMismatch):
        _verify_mach(
            private,
            _machine_payload(),
            options=MachineVerifyOptions(expected_policy_ids=[OTHER_POLICY]),
        )


def test_machine_iat_in_the_future_is_not_yet_valid(private: MlDsaPrivate) -> None:
    with pytest.raises(FileNotYetValid):
        _verify_mach(private, _machine_payload(iat=NOW + 120))


# ----------------------------------------------------------------------------- pair helper


@pytest.fixture
def key_set(private: MlDsaPrivate) -> SigningKeySet:
    return SigningKeySet.from_public_keys([base64.b64encode(private.public().spki_der()).decode()])


def _pair(
    private: MlDsaPrivate,
    key_set: SigningKeySet,
    *,
    lic: dict[str, Any] | None = None,
    mach: dict[str, Any] | None = None,
    lic_encrypted: bool = True,
    mach_encrypted: bool = True,
    options: LicenseVerifyOptions | None = None,
    fingerprint: str = FINGERPRINT,
) -> Any:
    return verify_license_and_machine(
        _lic(private, lic or _license_payload(), encrypted=lic_encrypted),
        _mach(private, mach or _machine_payload(), encrypted=mach_encrypted),
        LICENSE_KEY,
        fingerprint,
        key_set,
        options,
        now=NOW,
    )


def test_the_pair_helper_verifies_both_files_and_returns_both(
    private: MlDsaPrivate, key_set: SigningKeySet
) -> None:
    opts = LicenseVerifyOptions(
        expected_product_id=PRODUCT, require_encrypted=True, require_expiry=True
    )

    result = _pair(private, key_set, options=opts)

    assert result.license.license.product_id == UUID(PRODUCT)
    assert result.machine.machine.license_id == UUID(LICENSE_ID)
    assert result.machine.raw_payload["data"]["id"] == MACHINE_ID


def test_the_pair_helper_refuses_a_machine_file_of_another_license(
    private: MlDsaPrivate, key_set: SigningKeySet
) -> None:
    mach = _machine_payload(attributes={"license_id": "018f2f3a-0000-7000-8000-0000000000b2"})

    with pytest.raises(LicenseMismatch):
        _pair(private, key_set, mach=mach)


def test_the_pair_helper_refuses_a_machine_file_of_another_policy(
    private: MlDsaPrivate, key_set: SigningKeySet
) -> None:
    mach = _machine_payload(attributes={"policy_id": OTHER_POLICY})

    with pytest.raises(PolicyMismatch):
        _pair(private, key_set, mach=mach)


def test_the_pair_helper_refuses_another_fingerprint(
    private: MlDsaPrivate, key_set: SigningKeySet
) -> None:
    # Plain machine file, so the compare (not the decrypt key) is what refuses it.
    with pytest.raises(FingerprintMismatch):
        _pair(private, key_set, mach_encrypted=False, fingerprint="FP-B")


def test_the_pair_helper_requires_both_files_encrypted_when_asked(
    private: MlDsaPrivate, key_set: SigningKeySet
) -> None:
    opts = LicenseVerifyOptions(require_encrypted=True)

    with pytest.raises(EncryptionRequired):
        _pair(private, key_set, mach_encrypted=False, options=opts)
    with pytest.raises(EncryptionRequired):
        _pair(private, key_set, lic_encrypted=False, options=opts)


def test_the_pair_helper_applies_the_licence_options_to_the_licence(
    private: MlDsaPrivate, key_set: SigningKeySet
) -> None:
    with pytest.raises(ProductMismatch):
        _pair(private, key_set, options=LicenseVerifyOptions(expected_product_id=OTHER_PRODUCT))


@pytest.mark.parametrize("scheme", [None, "ML_DSA_87_SIGN"])
def test_the_pair_helper_accepts_a_null_or_ml_dsa_87_scheme_on_the_signed_licence(
    private: MlDsaPrivate, key_set: SigningKeySet, scheme: str | None
) -> None:
    # A null scheme means ML_DSA_87_SIGN, the only value the server accepts.
    lic = _license_payload(attributes={"scheme": scheme})

    assert _pair(private, key_set, lic=lic).machine.machine.fingerprint == FINGERPRINT


@pytest.mark.parametrize(
    "scheme",
    ["ED25519_SIGN", "RSA_2048_PKCS1_SIGN", "ECDSA_P256_SIGN", "ECDSA_P384_SIGN", "SOMETHING_NEW"],
)
def test_the_pair_helper_refuses_any_other_scheme_without_a_value_error_from_the_enum(
    private: MlDsaPrivate, key_set: SigningKeySet, scheme: str
) -> None:
    lic = _license_payload(attributes={"scheme": scheme})

    with pytest.raises(SchemeNotSupportedError) as caught:
        _pair(private, key_set, lic=lic)

    assert caught.value.code == "SCHEME_NOT_SUPPORTED"


@pytest.mark.parametrize("scheme", [7, True, ["ML_DSA_87_SIGN"]])
def test_the_pair_helper_refuses_a_scheme_that_is_not_a_string(
    private: MlDsaPrivate, key_set: SigningKeySet, scheme: object
) -> None:
    lic = _license_payload(attributes={"scheme": scheme})

    with pytest.raises(ValueError, match="scheme"):
        _pair(private, key_set, lic=lic)


# ----------------------------------------------------------------------------- review follow-ups


@pytest.mark.parametrize(
    "attributes",
    [{}, {"suspended": True}, {"expiry": "2020-01-01T00:00:00Z"}],
    ids=["file_exp_only", "suspended", "licence_expired"],
)
def test_an_expired_or_suspended_file_of_another_product_is_a_product_mismatch(
    private: MlDsaPrivate, attributes: dict[str, Any]
) -> None:
    # Product/policy come before anything that carries the licence: a foreign licence must
    # never reach a grace-period handler as an "expired" or "suspended" error.
    payload = _license_payload(
        exp=NOW - 1000, attributes={"product_id": OTHER_PRODUCT, **attributes}
    )

    with pytest.raises(ProductMismatch) as caught:
        _verify_lic(private, payload, options=LicenseVerifyOptions(expected_product_id=PRODUCT))

    assert not hasattr(caught.value, "license")
    assert not hasattr(caught.value, "claims")


@pytest.mark.parametrize(
    "attributes",
    [{}, {"suspended": True}, {"expiry": "2020-01-01T00:00:00Z"}],
    ids=["file_exp_only", "suspended", "licence_expired"],
)
def test_an_expired_or_suspended_file_of_another_policy_is_a_policy_mismatch(
    private: MlDsaPrivate, attributes: dict[str, Any]
) -> None:
    payload = _license_payload(exp=NOW - 1000, attributes=attributes)

    with pytest.raises(PolicyMismatch):
        _verify_lic(
            private, payload, options=LicenseVerifyOptions(expected_policy_ids=[OTHER_POLICY])
        )


def test_the_matching_product_still_gets_the_carrying_errors(
    private: MlDsaPrivate,
) -> None:
    opts = LicenseVerifyOptions(expected_product_id=PRODUCT, expected_policy_ids=[POLICY])

    with pytest.raises(LicenseFileExpired) as expired:
        _verify_lic(private, _license_payload(exp=NOW - 1000), options=opts)
    with pytest.raises(LicenseSuspended) as suspended:
        _verify_lic(private, _license_payload(attributes={"suspended": True}), options=opts)

    assert expired.value.license.product_id == UUID(PRODUCT)
    assert suspended.value.license.product_id == UUID(PRODUCT)
    assert suspended.value.claims.jti == "jti-1"


def test_required_entitlements_are_exact_and_case_sensitive(
    private: MlDsaPrivate,
) -> None:
    payload = _license_payload(attributes={"entitlements": ["pro"]})

    with pytest.raises(EntitlementsMissing) as caught:
        _verify_lic(private, payload, options=LicenseVerifyOptions(required_entitlements=["Pro"]))

    assert caught.value.missing == ("Pro",)
    _verify_lic(private, payload, options=LicenseVerifyOptions(required_entitlements=["pro"]))


def test_a_deeply_nested_unauthenticated_payload_is_not_a_recursion_error(
    private: MlDsaPrivate,
) -> None:
    # Read after every key failed, to pick between two error labels; it must stay a ValueError
    # family / InvalidSignature, never a RecursionError out of json.loads.
    from tamga.checkout.key_set import SigningKeySet

    other = generate_ml_dsa()[0].public().spki_der()
    key_set = SigningKeySet.from_public_keys([base64.b64encode(other).decode()])
    enc = base64.b64encode(b"[" * 200_000 + b"]" * 200_000).decode()
    cert = _pem(LIC_HEADER, LIC_FOOTER, enc, private.sign_license_file(enc.encode()), ALG_PLAIN)

    with pytest.raises((InvalidSignature, ValueError)):
        LicenseFile.parse(cert).verify_with_key_set(key_set, LICENSE_KEY, NOW)


def test_a_trailing_newline_does_not_pass_the_strict_timestamp_parser() -> None:
    from tamga.checkout.license_file import parse_rfc3339_to_unix

    with pytest.raises(ValueError, match="RFC 3339"):
        parse_rfc3339_to_unix("2030-01-01T00:00:00Z\n")


def test_certificate_resources_do_not_print_the_certificate() -> None:
    from tamga.models.license import LicenseFileResource
    from tamga.models.machine import MachineFileResource

    secret_looking = "BASE64OFAPLAINLICENSEWITHTHEKEYINSIDE"
    lic = LicenseFileResource(secret_looking, "a", [], None, None, "x")
    mach = MachineFileResource(secret_looking, "a", [], None, None, "x")

    assert secret_looking not in repr(lic)
    assert secret_looking not in repr(mach)
