"""2026-11 hardening, online half: product pin, scope, activation rollback, secrets (B2, B5, B6)."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any
from uuid import UUID

import httpx
import pytest

from tamga.client import TamgaClient, TamgaConfig
from tamga.errors import (
    ActivationRejected,
    ActivationRollbackFailed,
    BodyInvalidError,
    EncryptionRequiredError,
    LicenseExpiredError,
    LicenseSuspendedError,
    MachineOverLimitError,
    NotFoundError,
    TamgaError,
    parse_error_envelope,
)
from tamga.models.license import LicenseResource, LicenseScope
from tamga.models.validation import ValidationCode
from tamga.transport import BasicAuth, BearerAuth, LicenseAuth, QueryParamAuth
from tests.ml_dsa_support import generate_ml_dsa

ACCOUNT = "018f2f3a-0000-7000-8000-000000000001"
BASE = f"/v1/accounts/{ACCOUNT}"
LICENSE_ID = UUID("018f2f3a-0000-7000-8000-000000000050")
MACHINE_ID = UUID("018f2f3a-0000-7000-8000-000000000051")
PRODUCT = UUID("018f2f3a-0000-7000-8000-0000000000d1")
OTHER_PRODUCT = UUID("018f2f3a-0000-7000-8000-0000000000d2")
POLICY = UUID("018f2f3a-0000-7000-8000-0000000000c1")
SECRET = "S3CR3T-credential-value-0123456789"

Handler = Callable[[httpx.Request], httpx.Response]


def _client(handler: Handler, **config: Any) -> TamgaClient:
    cfg = TamgaConfig(account_id=ACCOUNT, host="api.example.test", max_retries=0, **config)
    return TamgaClient(cfg, transport=httpx.MockTransport(handler))


def _validation(
    *,
    product: UUID | None = PRODUCT,
    policy: UUID | None = POLICY,
    valid: bool = True,
    code: str = "VALID",
) -> httpx.Response:
    attributes: dict[str, Any] = {"key": SECRET, "status": "ACTIVE"}
    if product is not None:
        attributes["product_id"] = str(product)
    if policy is not None:
        attributes["policy_id"] = str(policy)
    return httpx.Response(
        200,
        json={
            "data": {"id": str(LICENSE_ID), "type": "licenses", "attributes": attributes},
            "meta": {"ts": "2026-01-01T00:00:00Z", "valid": valid, "detail": "d", "code": code},
        },
    )


# ----------------------------------------------------------------------------- B5.1 / B2


def test_validate_by_key_sends_the_scope_as_a_top_level_member() -> None:
    seen: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content))
        return _validation()

    scope = LicenseScope(product=PRODUCT, policy=POLICY, fingerprint="fp", entitlements=["a"])
    _client(handler).licenses.validate_by_key("KEY", scope=scope)

    assert seen == [
        {
            "key": "KEY",
            "scope": {
                "product": str(PRODUCT),
                "policy": str(POLICY),
                "entitlements": ["a"],
                "fingerprint": "fp",
            },
        }
    ]


def test_validate_by_key_without_scope_keeps_the_flat_body() -> None:
    seen: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content))
        return _validation()

    _client(handler).licenses.validate_by_key("KEY")

    assert seen == [{"key": "KEY"}]


def test_validate_by_key_drops_version_and_checksum_client_side() -> None:
    seen: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content))
        return _validation()

    _client(handler).licenses.validate_by_key(
        "KEY", scope=LicenseScope(version="1.0", checksum="abc")
    )

    assert seen == [{"key": "KEY"}]


def test_the_client_product_pin_is_merged_into_every_validation_scope() -> None:
    bodies: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        bodies.append(json.loads(request.content))
        return _validation()

    client = _client(handler, product_id=PRODUCT)
    client.licenses.validate_by_key("KEY")
    client.licenses.validate_by_id(LICENSE_ID)
    client.licenses.validate_by_id(LICENSE_ID, LicenseScope(fingerprint="fp"))

    assert bodies[0]["scope"] == {"product": str(PRODUCT)}
    assert bodies[1]["meta"]["scope"] == {"product": str(PRODUCT)}
    assert bodies[2]["meta"]["scope"] == {"product": str(PRODUCT), "fingerprint": "fp"}


def test_an_explicit_scope_product_wins_over_the_pin() -> None:
    bodies: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        bodies.append(json.loads(request.content))
        return _validation(product=OTHER_PRODUCT)

    result = _client(handler, product_id=PRODUCT).licenses.validate_by_key(
        "KEY", scope=LicenseScope(product=OTHER_PRODUCT)
    )

    assert bodies[0]["scope"]["product"] == str(OTHER_PRODUCT)
    assert result.meta.valid is True


# ----------------------------------------------------------------------------- B5.2


@pytest.mark.parametrize("by", ["key", "id"])
def test_a_valid_reply_for_another_product_is_flipped(by: str) -> None:
    client = _client(lambda request: _validation(product=OTHER_PRODUCT))
    scope = LicenseScope(product=PRODUCT)

    result = (
        client.licenses.validate_by_key("KEY", scope=scope)
        if by == "key"
        else client.licenses.validate_by_id(LICENSE_ID, scope)
    )

    assert result.meta.valid is False
    assert result.meta.code is ValidationCode.PRODUCT_SCOPE_MISMATCH
    assert OTHER_PRODUCT.hex not in result.meta.detail


def test_a_valid_reply_for_another_policy_is_flipped() -> None:
    other_policy = UUID("018f2f3a-0000-7000-8000-0000000000c9")
    client = _client(lambda request: _validation(policy=other_policy))

    result = client.licenses.validate_by_key("KEY", scope=LicenseScope(policy=POLICY))

    assert result.meta.valid is False
    assert result.meta.code is ValidationCode.POLICY_SCOPE_MISMATCH


def test_the_flip_overrides_whatever_code_the_server_gave() -> None:
    client = _client(
        lambda request: _validation(product=OTHER_PRODUCT, valid=False, code="EXPIRED")
    )

    result = client.licenses.validate_by_key("KEY", scope=LicenseScope(product=PRODUCT))

    assert result.meta.code is ValidationCode.PRODUCT_SCOPE_MISMATCH


def test_a_matching_reply_is_left_alone() -> None:
    result = _client(lambda request: _validation()).licenses.validate_by_key(
        "KEY", scope=LicenseScope(product=PRODUCT)
    )

    assert result.meta.valid is True
    assert result.meta.code is ValidationCode.VALID


def test_an_absent_product_id_under_a_product_scope_is_a_mismatch() -> None:
    # Fail-closed: a reply that does not say which product it is for has not shown it is yours.
    client = _client(lambda request: _validation(product=None))

    by_key = client.licenses.validate_by_key("KEY", scope=LicenseScope(product=PRODUCT))
    by_id = client.licenses.validate_by_id(LICENSE_ID, LicenseScope(product=PRODUCT))

    for result in (by_key, by_id):
        assert result.meta.valid is False
        assert result.meta.code is ValidationCode.PRODUCT_SCOPE_MISMATCH
        assert "absent" in result.meta.detail


def test_an_absent_policy_id_under_a_policy_scope_is_a_mismatch() -> None:
    client = _client(lambda request: _validation(policy=None))

    result = client.licenses.validate_by_key("KEY", scope=LicenseScope(policy=POLICY))

    assert result.meta.valid is False
    assert result.meta.code is ValidationCode.POLICY_SCOPE_MISMATCH


def test_a_reply_with_no_licence_data_at_all_under_a_scope_is_a_mismatch() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "data": None,
                "meta": {
                    "ts": "2026-01-01T00:00:00Z",
                    "valid": True,
                    "detail": "d",
                    "code": "VALID",
                },
            },
        )

    result = _client(handler).licenses.validate_by_key("KEY", scope=LicenseScope(product=PRODUCT))

    assert result.meta.valid is False
    assert result.meta.code is ValidationCode.PRODUCT_SCOPE_MISMATCH


def test_the_scope_assertion_does_not_relabel_a_non_2xx_reply() -> None:
    with pytest.raises(NotFoundError):
        _client(lambda request: _error(404, "NOT_FOUND")).licenses.validate_by_key(
            "KEY", scope=LicenseScope(product=PRODUCT)
        )


def test_an_unscoped_validation_is_not_asserted() -> None:
    result = _client(lambda request: _validation(product=None)).licenses.validate_by_key("KEY")

    assert result.meta.valid is True


def test_the_assertion_runs_on_a_server_that_dropped_the_scope() -> None:
    # An old server answers VALID for any licence; only the client can notice.
    def handler(request: httpx.Request) -> httpx.Response:
        assert "scope" in json.loads(request.content)
        return _validation(product=OTHER_PRODUCT)

    result = _client(handler, product_id=PRODUCT).licenses.validate_by_key("KEY")

    assert result.meta.valid is False


def test_quick_validate_is_flat_unscoped_and_documented_as_not_product_bound() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, json={"ts": "2026-01-01T00:00:00Z", "valid": True, "detail": "d", "code": "VALID"}
        )

    result = _client(handler, product_id=PRODUCT).licenses.quick_validate(LICENSE_ID)

    assert result.license is None
    assert result.meta.valid is True
    doc = " ".join((type(_client(handler).licenses).quick_validate.__doc__ or "").split())
    assert "Not product-bound" in doc
    assert "validate_by_id" in doc


# ----------------------------------------------------------------------------- B5.3


def _activation_handler(
    verdict: dict[str, Any] | None,
    *,
    delete_status: int = 204,
    calls: list[str] | None = None,
    scopes: list[Any] | None = None,
) -> Handler:
    def handler(request: httpx.Request) -> httpx.Response:
        if calls is not None:
            calls.append(f"{request.method} {request.url.path.removeprefix(BASE)}")
        if request.method == "POST" and request.url.path == f"{BASE}/machines":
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
            if scopes is not None:
                scopes.append(json.loads(request.content).get("meta", {}).get("scope"))
            if verdict is None:
                raise httpx.ConnectError("boom", request=request)
            return _validation(**verdict)
        if request.method == "DELETE":
            if delete_status >= 400:
                return httpx.Response(
                    500, json={"errors": [{"code": "INTERNAL_SERVER_ERROR", "detail": "x"}]}
                )
            return httpx.Response(delete_status)
        raise AssertionError(f"unexpected {request.method} {request.url}")

    return handler


def test_activation_keeps_the_machine_on_a_valid_verdict() -> None:
    calls: list[str] = []

    machine = _client(_activation_handler({}, calls=calls)).machines.activate_machine(
        LICENSE_ID, "fp"
    )

    assert machine.id == MACHINE_ID
    assert not any(c.startswith("DELETE") for c in calls)


@pytest.mark.parametrize(
    "code",
    [
        "SUSPENDED",
        "EXPIRED",
        "PRODUCT_SCOPE_MISMATCH",
        "POLICY_SCOPE_MISMATCH",
        "ENTITLEMENTS_MISSING",
        "OVERDUE",
        "TOO_MANY_USERS",
        "UNKNOWN",
    ],
)
def test_activation_rolls_back_on_any_non_valid_verdict(code: str) -> None:
    calls: list[str] = []
    handler = _activation_handler({"valid": False, "code": code}, calls=calls)

    with pytest.raises(ActivationRejected) as caught:
        _client(handler).machines.activate_machine(LICENSE_ID, "fp")

    assert caught.value.code == code
    assert caught.value.validation_code.value == code
    assert caught.value.rollback_error is None
    assert caught.value.machine_id == MACHINE_ID
    assert isinstance(caught.value, TamgaError)
    assert "DELETE /machines/" + str(MACHINE_ID) in calls


def test_activation_rolls_back_when_the_reply_is_for_another_product() -> None:
    # The server said VALID; the client-side assertion is what refuses it.
    calls: list[str] = []
    handler = _activation_handler({"product": OTHER_PRODUCT}, calls=calls)

    with pytest.raises(ActivationRejected) as caught:
        _client(handler, product_id=PRODUCT).machines.activate_machine(LICENSE_ID, "fp")

    assert caught.value.validation_code is ValidationCode.PRODUCT_SCOPE_MISMATCH
    assert any(c.startswith("DELETE") for c in calls)


def test_activation_sends_the_pin_and_an_explicit_scope() -> None:
    scopes: list[Any] = []
    client = _client(_activation_handler({}, scopes=scopes), product_id=PRODUCT)

    client.machines.activate_machine(LICENSE_ID, "fp")
    client.machines.activate_machine(LICENSE_ID, "fp", scope=LicenseScope(entitlements=["a"]))

    assert scopes == [
        {"product": str(PRODUCT)},
        {"product": str(PRODUCT), "entitlements": ["a"]},
    ]


def test_over_limit_keeps_its_dedicated_error_when_the_rollback_succeeds() -> None:
    handler = _activation_handler({"valid": False, "code": "TOO_MANY_MACHINES"})

    with pytest.raises(MachineOverLimitError) as caught:
        _client(handler).machines.activate_machine(LICENSE_ID, "fp")

    assert caught.value.rolled_back is True


@pytest.mark.parametrize("code", ["SUSPENDED", "TOO_MANY_MACHINES"])
def test_a_failed_rollback_is_reported_with_both_failures(code: str) -> None:
    handler = _activation_handler({"valid": False, "code": code}, delete_status=500)

    with pytest.raises(ActivationRollbackFailed) as caught:
        _client(handler).machines.activate_machine(LICENSE_ID, "fp")

    error = caught.value
    assert isinstance(error, ActivationRejected)  # one `except ActivationRejected` covers both
    assert error.code == "ACTIVATION_ROLLBACK_FAILED"
    assert error.rejection_code == code
    assert code in error.rejection_detail
    assert error.validation_code.value == code
    assert error.machine_id == MACHINE_ID
    assert error.rollback_error is not None
    assert error.__cause__ is error.rollback_error
    assert "ROLLBACK FAILED" in error.detail
    assert str(MACHINE_ID) in error.detail


def test_heartbeat_not_started_keeps_the_machine() -> None:
    # A machine created a moment ago cannot have pinged; rolling back would fail every
    # activation under a policy that requires heartbeats.
    calls: list[str] = []
    handler = _activation_handler({"valid": False, "code": "HEARTBEAT_NOT_STARTED"}, calls=calls)

    machine = _client(handler).machines.activate_machine(LICENSE_ID, "fp")

    assert machine.id == MACHINE_ID
    assert not any(c.startswith("DELETE") for c in calls)


def test_a_network_error_during_validation_is_surfaced_and_deletes_nothing() -> None:
    calls: list[str] = []

    with pytest.raises(httpx.ConnectError):
        _client(_activation_handler(None, calls=calls)).machines.activate_machine(LICENSE_ID, "fp")

    assert not any(c.startswith("DELETE") for c in calls)


def test_idempotent_activation_passes_its_scope_through() -> None:
    scopes: list[Any] = []
    client = _client(_activation_handler({}, scopes=scopes))

    client.machines.activate_machine_idempotent(LICENSE_ID, "fp", scope=LicenseScope(policy=POLICY))

    assert scopes == [{"policy": str(POLICY)}]


# ----------------------------------------------------------------------------- B5.5


def _error(status: int, code: str) -> httpx.Response:
    return httpx.Response(
        status, json={"errors": [{"status": str(status), "code": code, "detail": "d"}]}
    )


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        ("ENCRYPTION_REQUIRED", EncryptionRequiredError),
        ("LICENSE_SUSPENDED", LicenseSuspendedError),
        ("LICENSE_EXPIRED", LicenseExpiredError),
    ],
)
def test_the_new_422_server_codes_parse_into_typed_errors(code: str, expected: type) -> None:
    body = json.dumps({"errors": [{"status": "422", "code": code, "detail": "d"}]}).encode()

    error = parse_error_envelope(422, body)

    assert isinstance(error, expected)
    assert error.status == 422
    assert error.code == code


@pytest.mark.parametrize(
    ("auth", "expected"),
    [
        (LicenseAuth("KEY"), "true"),
        (BasicAuth(license_key="KEY"), "true"),
        (BearerAuth("tok-1"), "false"),
        (BasicAuth(email="a@b.c", password="p"), "false"),
        (None, "false"),
    ],
)
def test_checkout_defaults_to_encrypted_only_under_licence_key_auth(
    auth: Any, expected: str
) -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, content=b"cert")

    client = _client(handler, default_auth=auth)
    client.licenses.check_out(LICENSE_ID, as_bytes=True)
    client.machines.check_out(MACHINE_ID, as_bytes=True)

    assert [r.url.params["encrypt"] for r in seen] == [expected, expected]


def test_an_explicit_encrypt_false_is_respected_and_ttl_is_passed_through() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, content=b"cert")

    client = _client(handler, default_auth=LicenseAuth("KEY"))
    client.licenses.check_out(LICENSE_ID, encrypt=False, ttl=3600, as_bytes=True)
    client.machines.check_out(MACHINE_ID, encrypt=False, ttl=3600, as_bytes=True)

    assert [dict(r.url.params) for r in seen] == [
        {"encrypt": "false", "ttl": "3600"},
        {"encrypt": "false", "ttl": "3600"},
    ]


def test_post_checkout_sends_the_resolved_encrypt_in_the_body() -> None:
    bodies: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        bodies.append(json.loads(request.content))
        return httpx.Response(
            200,
            json={
                "data": {
                    "id": "f",
                    "type": "license-files",
                    "attributes": {
                        "certificate": "c",
                        "algorithm": "a",
                        "includes": [],
                        "ttl": None,
                        "expiry": None,
                        "issued": "x",
                    },
                }
            },
        )

    _client(handler, default_auth=LicenseAuth("KEY")).licenses.check_out(LICENSE_ID, ttl=60)

    assert bodies == [{"meta": {"encrypt": True, "ttl": 60}}]


# ----------------------------------------------------------------------------- B6


def test_no_auth_type_prints_its_secret() -> None:
    secrets_and_objects: list[tuple[str, object]] = [
        (SECRET, BearerAuth(SECRET)),
        (SECRET, LicenseAuth(SECRET)),
        (SECRET, QueryParamAuth(SECRET)),
        (SECRET, BasicAuth(license_key=SECRET)),
        (SECRET, BasicAuth(token=SECRET)),
        (SECRET, BasicAuth(email="a@b.c", password=SECRET)),
    ]
    for secret, obj in secrets_and_objects:
        for text in (repr(obj), str(obj), f"{obj}", f"{obj!r}"):
            assert secret not in text, type(obj).__name__
        assert "***" in repr(obj)


def test_the_basic_auth_email_is_kept_since_it_is_not_a_secret() -> None:
    assert "a@b.c" in repr(BasicAuth(email="a@b.c", password=SECRET))


def test_config_and_client_reprs_never_print_credentials() -> None:
    for auth in (
        BearerAuth(SECRET),
        LicenseAuth(SECRET),
        QueryParamAuth(SECRET),
        BasicAuth(license_key=SECRET),
    ):
        config = TamgaConfig(account_id=ACCOUNT, host="h", default_auth=auth)
        client = TamgaClient(config, transport=httpx.MockTransport(lambda r: httpx.Response(204)))
        for obj in (config, client, client.licenses, client.machines):
            assert SECRET not in repr(obj)
            assert SECRET not in str(obj)


def test_the_license_resource_never_prints_its_key() -> None:
    resource = LicenseResource(
        id=LICENSE_ID, type="licenses", attributes={"key": SECRET, "status": "ACTIVE"}
    )

    assert SECRET not in repr(resource)
    assert SECRET not in str(resource)
    assert "ACTIVE" in repr(resource)  # the rest is still useful in a log
    assert resource.attributes["key"] == SECRET  # redaction is display-only


def test_a_validation_result_and_a_verified_file_do_not_print_the_key() -> None:
    result = _client(lambda request: _validation()).licenses.validate_by_key("KEY")

    assert SECRET not in repr(result)
    assert SECRET not in str(result)


def _boom(message: str) -> Handler:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(message.format(url=str(request.url)), request=request)

    return handler


def test_a_transport_error_with_query_auth_carries_neither_query_nor_secret() -> None:
    client = _client(
        _boom("connection to {url} failed"), default_auth=QueryParamAuth(SECRET, "token")
    )

    with pytest.raises(httpx.ConnectError) as caught:
        client.licenses.get(LICENSE_ID)

    error = caught.value
    for text in (str(error), repr(error), str(error.request.url), repr(error.request)):
        assert SECRET not in text
    assert "token=" not in str(error)
    assert "connection to" in str(error)  # still diagnosable
    assert error.__cause__ is None
    assert error.__context__ is None


def test_query_param_auth_is_actually_sent_on_the_sub_client_routes() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return _validation()

    client = _client(handler, default_auth=QueryParamAuth(SECRET, "auth"))
    client.licenses.validate_by_id(LICENSE_ID)
    client.licenses.validate_by_key("KEY")

    assert [r.url.params.get("auth") for r in seen] == [SECRET, SECRET]
    assert all("Authorization" not in r.headers for r in seen)


def test_a_header_credential_in_a_transport_error_is_scrubbed_too() -> None:
    client = _client(
        _boom("failed with Authorization: Bearer " + SECRET), default_auth=BearerAuth(SECRET)
    )

    with pytest.raises(httpx.ConnectError) as caught:
        client.licenses.get(LICENSE_ID)

    assert SECRET not in str(caught.value)


def test_the_transport_error_class_is_preserved_so_existing_handlers_keep_working() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow", request=request)

    with pytest.raises(httpx.ReadTimeout):
        _client(handler, default_auth=BearerAuth(SECRET)).licenses.get(LICENSE_ID)


def test_the_presigned_download_url_query_is_not_leaked_by_a_transport_error() -> None:
    presigned = "https://storage.example.test/obj?X-Amz-Signature=" + "a" * 40

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "storage.example.test":
            raise httpx.ConnectError(f"cannot reach {request.url}", request=request)
        return httpx.Response(
            200,
            json={
                "data": {
                    "id": "018f2f3a-0000-7000-8000-0000000000a9",
                    "type": "artifacts",
                    "attributes": {
                        "filename": "f",
                        "filetype": "exe",
                        "platform": "linux",
                        "arch": "x86",
                        "status": "UPLOADED",
                        "checksum": "0" * 64,
                        "redirectUrl": presigned,
                        "created": "2026-01-01T00:00:00Z",
                        "updated": "2026-01-01T00:00:00Z",
                    },
                }
            },
        )

    with pytest.raises(httpx.ConnectError) as caught:
        _client(handler, default_auth=LicenseAuth("KEY")).artifacts.download(
            UUID("018f2f3a-0000-7000-8000-0000000000a9")
        )

    assert "X-Amz-Signature" not in str(caught.value)
    assert "a" * 40 not in str(caught.value)


def test_not_found_still_raises_its_typed_error() -> None:
    with pytest.raises(NotFoundError):
        _client(lambda request: _error(404, "NOT_FOUND")).licenses.get(LICENSE_ID)


# ----------------------------------------------------------------------------- review follow-ups


def _signing_client(handler: Handler) -> TamgaClient:
    from tamga.checkout.key_set import SigningKeySet
    from tamga.response_signing import ResponseSigning

    key_set = SigningKeySet.from_public_keys([generate_ml_dsa()[1].spki_b64()])
    return _client(
        handler,
        default_auth=LicenseAuth("KEY"),
        response_signing=ResponseSigning(key_set=key_set, require=False),
    )


def test_a_reply_for_a_different_licence_key_is_refused_when_signing_is_on() -> None:
    # A signature does not bind the request body, so a rogue host could replay the nonce
    # against another licence's key; the reply's own embedded key gives it away.
    from tamga.errors import ResponseSignatureInvalidError

    client = _signing_client(lambda request: _validation())  # embeds SECRET as the key

    with pytest.raises(ResponseSignatureInvalidError) as caught:
        client.licenses.validate_by_key("A-DIFFERENT-KEY")

    assert "A-DIFFERENT-KEY" not in str(caught.value)
    assert SECRET not in str(caught.value)


def test_a_reply_for_the_same_licence_key_is_accepted() -> None:
    client = _signing_client(lambda request: _validation())

    assert client.licenses.validate_by_key(SECRET).meta.valid is True


def test_the_key_echo_check_is_skipped_when_the_reply_carries_no_key() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        response = _validation()
        body = json.loads(response.content)
        del body["data"]["attributes"]["key"]
        return httpx.Response(200, json=body)

    assert _signing_client(handler).licenses.validate_by_key("ANY").meta.valid is True


@pytest.mark.parametrize("failure", ["signature", "client_error", "malformed"])
def test_activation_rolls_back_when_the_validation_reply_cannot_be_trusted(failure: str) -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(f"{request.method} {request.url.path.removeprefix(BASE)}")
        if request.method == "POST" and request.url.path == f"{BASE}/machines":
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
            if failure == "client_error":
                return _error(403, "FORBIDDEN")
            if failure == "malformed":
                return httpx.Response(200, content=b"not json")
            return _validation()  # unsigned while signing is required -> MISSING
        return httpx.Response(204)

    from tamga.checkout.key_set import SigningKeySet
    from tamga.response_signing import ResponseSigning

    config: dict[str, Any] = {}
    if failure == "signature":
        key_set = SigningKeySet.from_public_keys([generate_ml_dsa()[1].spki_b64()])
        config["response_signing"] = ResponseSigning(key_set=key_set, require=True)
    client = _client(handler, **config)

    with pytest.raises(ActivationRejected) as caught:
        client.machines.activate_machine(LICENSE_ID, "fp")

    assert caught.value.machine_id == MACHINE_ID
    assert caught.value.rollback_error is None
    assert "DELETE /machines/" + str(MACHINE_ID) in calls
    assert caught.value.__cause__ is not None


def test_activation_does_not_delete_on_a_transport_or_server_failure() -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.method)
        if request.method == "POST" and request.url.path == f"{BASE}/machines":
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
        return _error(503, "INTERNAL_SERVER_ERROR")

    with pytest.raises(TamgaError):
        _client(handler).machines.activate_machine(LICENSE_ID, "fp")

    assert "DELETE" not in calls


# ----------------------------------------------------------------------------- server error mapping


@pytest.mark.parametrize("status", [401, 422])
@pytest.mark.parametrize(
    ("code", "expected"),
    [("LICENSE_SUSPENDED", LicenseSuspendedError), ("LICENSE_EXPIRED", LicenseExpiredError)],
)
def test_licence_state_errors_map_by_code_whatever_the_http_status(
    status: int, code: str, expected: type
) -> None:
    # 401 for a licence-key bearer at authentication, 422 for a vendor token on checkout/proof.
    body = json.dumps({"errors": [{"status": str(status), "code": code, "detail": "d"}]}).encode()

    error = parse_error_envelope(status, body)

    assert type(error) is expected
    assert error.status == status


@pytest.mark.parametrize("status", [400, 422])
def test_body_invalid_maps_by_code_and_is_422_on_a_rejected_validate_key_body(
    status: int,
) -> None:
    body = json.dumps({"errors": [{"status": str(status), "code": "BODY_INVALID", "detail": "d"}]})

    error = parse_error_envelope(status, body.encode())

    assert type(error) is BodyInvalidError
    assert error.code == "BODY_INVALID"


def test_a_rejected_validate_key_body_surfaces_as_body_invalid_on_the_wire() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return _error(422, "BODY_INVALID")

    with pytest.raises(BodyInvalidError) as caught:
        _client(handler).licenses.validate_by_key("KEY", scope=LicenseScope(product=PRODUCT))

    assert caught.value.status == 422


@pytest.mark.parametrize("require", [False, True])
def test_signing_key_missing_surfaces_even_when_signing_is_not_required(require: bool) -> None:
    # The server never answers unsigned when a signature was asked for and the account has no
    # ML-DSA-87 key: it is a 422, and it must not become a silent downgrade to an unsigned verdict.
    from tamga.checkout.key_set import SigningKeySet
    from tamga.errors import SigningKeyMissingError
    from tamga.response_signing import ResponseSigning

    key_set = SigningKeySet.from_public_keys([generate_ml_dsa()[1].spki_b64()])
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return _error(422, "SIGNING_KEY_MISSING")

    client = _client(
        handler,
        default_auth=LicenseAuth("KEY"),
        response_signing=ResponseSigning(key_set=key_set, require=require),
    )

    for call in (
        lambda: client.licenses.validate_by_key("KEY"),
        lambda: client.licenses.validate_by_id(LICENSE_ID),
        lambda: client.licenses.quick_validate(LICENSE_ID),
    ):
        with pytest.raises(SigningKeyMissingError) as caught:
            call()
        assert caught.value.status == 422

    assert all("Tamga-Accept-Signature" in r.headers for r in seen)
