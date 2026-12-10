"""Edge and failure paths of the 2026-11 hardening: malformed signed input must fail closed.

Each test here drives a real input to a refusal (or an accepted boundary); none exists to touch a
line. The shared happy paths and vectors live in ``test_offline_hardening``,
``test_offline_proof_v3`` and ``test_response_signing``.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any
from uuid import UUID

import httpx
import pytest
from cryptography.exceptions import InvalidSignature

from tamga.checkout import LicenseVerifyOptions, SigningKeySet
from tamga.checkout.license_file import parse_rfc3339_to_unix
from tamga.client import TamgaClient, TamgaConfig
from tamga.errors import (
    ActivationRejected,
    ActivationRollbackFailed,
    ResponseSignatureInvalidError,
)
from tamga.models.license import LicenseResource, LicenseScope
from tamga.models.validation import ValidationCode
from tamga.proof import MAX_AGE_UNLIMITED, verify_offline_proof_v3
from tamga.response_signing import ResponseSigning, request_digest
from tamga.transport import LicenseAuth
from tests.ml_dsa_support import MlDsaPrivate, generate_ml_dsa, load_ml_dsa
from tests.test_offline_hardening import (
    NOW,
    PRODUCT,
    _license_payload,
    _verify_lic,
)

VECTOR_DIR = Path(__file__).parent / "fixtures" / "ml_dsa"
SIG_VECTORS = json.loads((VECTOR_DIR / "response-signature.json").read_text())
PROOF_VECTORS = json.loads((VECTOR_DIR / "offline-proof-v3.json").read_text())
VECTOR_PRIVATE = load_ml_dsa(SIG_VECTORS["private_key_pkcs8_b64"])
KEY_SET = SigningKeySet.from_public_keys([SIG_VECTORS["public_key_b64"]])
ACCOUNT = "01936f3e-0000-7000-8000-00000000a001"
BASE = f"/v1/accounts/{ACCOUNT}"


@pytest.fixture
def private() -> MlDsaPrivate:
    return generate_ml_dsa()[0]


# ----------------------------------------------------------------------------- licence file


def test_a_malformed_expected_product_id_is_a_clear_value_error(
    private: MlDsaPrivate,
) -> None:
    with pytest.raises(ValueError, match="expected_product_id is not a UUID"):
        _verify_lic(
            private, _license_payload(), options=LicenseVerifyOptions(expected_product_id="x")
        )


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("2030-01-01T00:00:00Z", 1_893_456_000),
        ("2030-01-01T00:00:00.123456789Z", 1_893_456_000),
        ("2030-01-01T05:00:00+05:00", 1_893_456_000),
        ("2029-12-31T19:00:00-05:00", 1_893_456_000),
        ("2030-01-01t00:00:00z", 1_893_456_000),
    ],
)
def test_rfc3339_offsets_and_fractions_are_honoured(value: str, expected: int) -> None:
    assert parse_rfc3339_to_unix(value) == expected


@pytest.mark.parametrize("bad", ["2030-01-01", "2030-01-01T00:00:00", "2030-13-45T00:00:00Z"])
def test_rfc3339_rejects_what_is_not_a_timestamp(bad: str) -> None:
    with pytest.raises(ValueError):
        parse_rfc3339_to_unix(bad)


def test_a_non_boolean_suspended_flag_is_a_payload_error(
    private: MlDsaPrivate,
) -> None:
    with pytest.raises(ValueError, match="suspended"):
        _verify_lic(private, _license_payload(attributes={"suspended": "false"}))


def test_a_non_list_entitlements_field_is_a_payload_error(
    private: MlDsaPrivate,
) -> None:
    with pytest.raises(ValueError, match="entitlements"):
        _verify_lic(
            private,
            _license_payload(attributes={"entitlements": "alpha"}),
            options=LicenseVerifyOptions(required_entitlements=["alpha"]),
        )


def test_every_max_property_reads_its_signed_attribute() -> None:
    resource = LicenseResource(
        id=UUID(int=1),
        type="licenses",
        attributes={
            "max_users": 7,
            "max_machines": 2,
            "entitlements": ["a"],
            "product_id": PRODUCT,
        },
    )

    assert resource.max_users == 7
    assert resource.max_machines == 2
    assert resource.max_cores is None
    assert resource.entitlements == ["a"]
    assert str(resource.product_id) == PRODUCT


def test_a_license_file_is_not_verifiable_with_a_malformed_policy_option(
    private: MlDsaPrivate,
) -> None:
    with pytest.raises(ValueError, match="expected_policy_ids"):
        _verify_lic(
            private, _license_payload(), options=LicenseVerifyOptions(expected_policy_ids=["nope"])
        )


# ----------------------------------------------------------------------------- proof v3


def _proof_parts() -> tuple[str, dict[str, Any]]:
    case = PROOF_VECTORS["cases"][0]
    return case["proof"], json.loads(case["payload_json"])


def _sign_proof(payload_bytes: bytes) -> str:
    segment = base64.urlsafe_b64encode(payload_bytes).rstrip(b"=").decode()
    sig = (
        base64.urlsafe_b64encode(VECTOR_PRIVATE.sign_proof(segment.encode())).rstrip(b"=").decode()
    )
    return f"v3.{segment}.{sig}"


def _verify_proof(proof: str, **overrides: Any) -> Any:
    expected = PROOF_VECTORS["expected"]
    kwargs: dict[str, Any] = {
        "account_id": expected["account_id"],
        "machine_id": expected["machine_id"],
        "fingerprint": expected["fingerprint"],
        "max_age": MAX_AGE_UNLIMITED,
        "now": 1764460800,
    }
    kwargs.update(overrides)
    return verify_offline_proof_v3(
        proof, SigningKeySet.from_public_keys([PROOF_VECTORS["public_key_b64"]]), **kwargs
    )


def test_a_signature_segment_that_is_not_decodable_base64url_is_malformed() -> None:
    proof, _ = _proof_parts()
    head, _sig = proof.rsplit(".", 1)

    with pytest.raises(ValueError, match="signature is not valid base64url"):
        _verify_proof(head + ".A")


def test_an_undecodable_payload_from_an_unknown_signer_is_a_signature_failure() -> None:
    # The kid probe runs on unauthenticated bytes after every key failed; garbage there must
    # still end as InvalidSignature, never as a decode error that hides the cause.
    other = SigningKeySet.from_public_keys([SIG_VECTORS["other_public_key_b64"]])
    proof = _sign_proof(b"x")
    head, sig = proof.rsplit(".", 1)

    with pytest.raises(InvalidSignature):
        verify_offline_proof_v3(
            "v3.A." + sig,
            other,
            account_id=UUID(int=1),
            machine_id=UUID(int=2),
            fingerprint="f",
            max_age=MAX_AGE_UNLIMITED,
            now=0,
        )
    assert head.startswith("v3.")


def test_a_signed_payload_that_is_not_json_is_malformed() -> None:
    with pytest.raises(ValueError, match="not valid JSON"):
        _verify_proof(_sign_proof(b"\xff\xfenot json"))


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda p: p["account"].update(id="not-a-uuid"), "account.id is not a UUID"),
        (lambda p: p.update(kid=7), "'kid'"),
        (lambda p: p["machine"].pop("fingerprint"), "machine.fingerprint"),
        (lambda p: p["license"].update(suspended="no"), "suspended"),
        (lambda p: p.update(iat=True), "'iat'"),
        (lambda p: p.update(v=True), "version"),
    ],
)
def test_a_signed_payload_with_a_malformed_field_is_a_payload_error(
    mutate: Any, message: str
) -> None:
    _, payload = _proof_parts()
    mutate(payload)

    with pytest.raises(ValueError, match=message):
        _verify_proof(_sign_proof(json.dumps(payload, separators=(",", ":")).encode()))


# ----------------------------------------------------------------------------- signed replies


def _config(case: dict[str, Any]) -> TamgaConfig:
    nonce = case["request"]["headers"]["Tamga-Accept-Signature"].split('nonce="')[1].rstrip('"')
    return TamgaConfig(
        account_id=ACCOUNT,
        host="api.example.test",
        default_auth=LicenseAuth("TAMGA-VECTOR-KEY-0001"),
        response_signing=ResponseSigning(
            key_set=KEY_SET, require=True, nonce_factory=lambda: nonce
        ),
        max_retries=0,
    )


def _signed_reply(body: bytes, *, status: int = 200) -> httpx.Response:
    """A genuinely signed reply (the vector key) to the vector's validate-key request."""
    case = SIG_VECTORS["cases"][0]
    digest = request_digest(body)
    nonce = case["request"]["headers"]["Tamga-Accept-Signature"].split('nonce="')[1].rstrip('"')
    params = (
        '("@status" "content-digest" "@method";req "@path";req "content-digest";req)'
        f';created=1764460800;keyid="{SIG_VECTORS["kid"]}";alg="ml-dsa-87";nonce="{nonce}"'
    )
    base = "\n".join(
        [
            f'"@status": {status}',
            f'"content-digest": {digest}',
            '"@method";req: POST',
            f'"@path";req: {case["request"]["path"]}',
            f'"content-digest";req: {request_digest(case["request"]["body"].encode())}',
            f'"@signature-params": {params}',
        ]
    )
    signature = base64.b64encode(VECTOR_PRIVATE.sign_response(base.encode())).decode()
    envelope = {
        "meta": {
            "signed": {
                "body": base64.b64encode(body).decode(),
                "content_digest": digest,
                "signature_input": "sig1=" + params,
                "signature": "sig1=:" + signature + ":",
            }
        }
    }
    return httpx.Response(status, content=json.dumps(envelope).encode())


def _validate_with(body: bytes) -> Any:
    case = SIG_VECTORS["cases"][0]
    client = TamgaClient(
        _config(case), transport=httpx.MockTransport(lambda request: _signed_reply(body))
    )
    return client.licenses.validate_by_key(
        "TAMGA-VECTOR-KEY-0001",
        scope=LicenseScope(product=UUID(SIG_VECTORS["expected_product_id"]), fingerprint="f" * 64),
    )


def _meta(ts: Any) -> bytes:
    return json.dumps(
        {
            "data": {
                "type": "licenses",
                "id": "01936f3e-0000-7000-8000-00000000b001",
                "attributes": {"product_id": SIG_VECTORS["expected_product_id"]},
            },
            "meta": {"ts": ts, "valid": True, "detail": "d", "code": "VALID"},
        }
    ).encode()


def test_a_timestamp_inside_the_skew_window_is_accepted() -> None:
    assert _validate_with(_meta("2025-11-30T00:00:59.000Z")).meta.valid is True


def test_a_timestamp_outside_the_skew_window_is_refused() -> None:
    with pytest.raises(ResponseSignatureInvalidError) as caught:
        _validate_with(_meta("2025-11-30T00:01:01.000Z"))

    assert "created is not close" in caught.value.detail


@pytest.mark.parametrize(
    "body",
    [
        b"not json at all",
        b"[]",
        b'{"meta": {"ts": true}}',
        b'{"meta": {"ts": 1764460800}}',
        b'{"meta": {"ts": "garbage"}}',
        b"{}",
    ],
    ids=["not_json", "list", "bool_ts", "numeric_ts", "unparseable_ts", "no_ts"],
)
def test_a_signed_2xx_reply_without_a_usable_timestamp_is_refused(body: bytes) -> None:
    with pytest.raises(ResponseSignatureInvalidError) as caught:
        _validate_with(body)

    assert "timestamp" in caught.value.detail


# ----------------------------------------------------------------------------- scope / activation


LICENSE_ID = UUID("018f2f3a-0000-7000-8000-000000000050")
MACHINE_ID = UUID("018f2f3a-0000-7000-8000-000000000051")
ACC = "018f2f3a-0000-7000-8000-000000000001"


def _client(handler: Any, **config: Any) -> TamgaClient:
    cfg = TamgaConfig(account_id=ACC, host="api.example.test", max_retries=0, **config)
    return TamgaClient(cfg, transport=httpx.MockTransport(handler))


def test_an_empty_validation_body_under_a_scope_is_a_mismatch_not_a_crash() -> None:
    result = _client(lambda request: httpx.Response(200)).licenses.validate_by_key(
        "KEY", scope=LicenseScope(product=UUID(PRODUCT))
    )

    assert result.meta.valid is False
    assert result.meta.code is ValidationCode.PRODUCT_SCOPE_MISMATCH


def test_a_garbage_product_id_in_the_reply_is_a_mismatch() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "data": {
                    "id": str(LICENSE_ID),
                    "type": "licenses",
                    "attributes": {"product_id": "not-a-uuid"},
                },
                "meta": {
                    "ts": "2026-01-01T00:00:00Z",
                    "valid": True,
                    "detail": "d",
                    "code": "VALID",
                },
            },
        )

    result = _client(handler).licenses.validate_by_key(
        "KEY", scope=LicenseScope(product=UUID(PRODUCT))
    )

    assert result.meta.code is ValidationCode.PRODUCT_SCOPE_MISMATCH


def test_an_untrusted_reply_whose_rollback_also_fails_reports_both() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path == f"/v1/accounts/{ACC}/machines":
            return httpx.Response(
                201,
                json={
                    "data": {
                        "id": str(MACHINE_ID),
                        "type": "machines",
                        "attributes": {"fingerprint": "fp"},
                    }
                },
            )
        if request.url.path.endswith("/actions/validate"):
            return httpx.Response(
                403, json={"errors": [{"status": "403", "code": "FORBIDDEN", "detail": "x"}]}
            )
        return httpx.Response(500, json={"errors": [{"code": "INTERNAL_SERVER_ERROR"}]})

    with pytest.raises(ActivationRollbackFailed) as caught:
        _client(handler).machines.activate_machine(LICENSE_ID, "fp")

    error = caught.value
    assert isinstance(error, ActivationRejected)
    assert error.code == "ACTIVATION_ROLLBACK_FAILED"
    assert error.rejection_code == "FORBIDDEN"
    assert error.machine_id == MACHINE_ID
    assert error.rollback_error is not None
    assert NOW  # the shared constant keeps this module's imports honest
