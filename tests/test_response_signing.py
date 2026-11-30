"""Signed validation responses (contract A5), against the shared golden vectors."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from uuid import UUID

import httpx
import pytest

from tamga.checkout.key_set import SigningKeySet
from tamga.client import TamgaClient, TamgaConfig
from tamga.errors import (
    NotFoundError,
    ResponseSignatureInvalidError,
    ResponseSignatureMissingError,
)
from tamga.models.validation import ValidationCode
from tamga.response_signing import ResponseSigning, new_nonce
from tamga.transport import LicenseAuth

VECTORS = json.loads(
    (Path(__file__).parent / "fixtures" / "hardening" / "response-signature.json").read_text()
)
CASES = {case["name"]: case for case in VECTORS["cases"]}
ACCOUNT = "01936f3e-0000-7000-8000-00000000a001"
LICENSE = UUID("01936f3e-0000-7000-8000-00000000b001")
PRODUCT = VECTORS["expected_product_id"]
KEY_SET = SigningKeySet.from_public_keys([VECTORS["public_key_b64"]])
VALIDATE_KEY_PATH = f"/v1/accounts/{ACCOUNT}/licenses/actions/validate-key"


def _nonce_of(case: dict[str, Any]) -> str:
    accept = case["request"]["tamga_accept_signature"]
    return accept.split('nonce="')[1].rstrip('"')


def _client(
    case: dict[str, Any],
    *,
    require: bool = True,
    key_set: SigningKeySet | None = KEY_SET,
    product_id: str | None = None,
    seen: list[httpx.Request] | None = None,
) -> TamgaClient:
    """A client whose server replies with the vector's response, whatever it was asked."""

    def handler(request: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(request)
        response = case["response"]
        return httpx.Response(
            response["status"],
            content=response["body"].encode(),
            headers=response["headers"],
        )

    signing = (
        ResponseSigning(key_set=key_set, require=require, nonce_factory=lambda: _nonce_of(case))
        if key_set is not None
        else None
    )
    config = TamgaConfig(
        account_id=ACCOUNT,
        host="api.example.test",
        default_auth=LicenseAuth("lic-key"),
        response_signing=signing,
        product_id=product_id,
        max_retries=0,
    )
    return TamgaClient(config, transport=httpx.MockTransport(handler))


def _call_for(case: dict[str, Any], client: TamgaClient) -> Any:
    """Issue the request the vector describes (validate-key or validate-by-id)."""
    if case["request"]["path"] == VALIDATE_KEY_PATH:
        return client.licenses.validate_by_key("lic-key")
    return client.licenses.validate_by_id(LICENSE)


def test_the_vector_file_has_the_six_agreed_cases() -> None:
    assert list(CASES) == [
        "valid",
        "tampered_body_valid_flipped",
        "replayed_with_other_request_nonce",
        "replayed_on_other_path",
        "created_far_from_meta_ts",
        "valid_but_other_product",
    ]
    assert VECTORS["kid"] == "fa2c5e76886abdef"


def test_vector_valid_verifies_and_the_request_carries_the_accept_header() -> None:
    seen: list[httpx.Request] = []
    client = _client(CASES["valid"], seen=seen)

    result = client.licenses.validate_by_key("lic-key")

    assert result.meta.valid is True
    assert result.meta.code is ValidationCode.VALID
    assert (
        seen[0].headers["Tamga-Accept-Signature"]
        == CASES["valid"]["request"]["tamga_accept_signature"]
    )
    assert seen[0].url.path == VALIDATE_KEY_PATH


@pytest.mark.parametrize(
    "name",
    [
        "tampered_body_valid_flipped",
        "replayed_with_other_request_nonce",
        "replayed_on_other_path",
        "created_far_from_meta_ts",
    ],
)
def test_vector_negatives_raise_response_signature_invalid(name: str) -> None:
    case = CASES[name]
    assert case["expect"].startswith("RESPONSE_SIGNATURE_INVALID")
    client = _client(case)

    with pytest.raises(ResponseSignatureInvalidError) as caught:
        _call_for(case, client)

    assert caught.value.code == "RESPONSE_SIGNATURE_INVALID"
    # The verdict body must never be echoed into the error.
    assert case["response"]["body"] not in str(caught.value)


def test_vector_valid_signature_for_the_wrong_product_is_flipped_by_the_pin() -> None:
    case = CASES["valid_but_other_product"]
    assert "PRODUCT_SCOPE_MISMATCH" in case["expect"]

    unpinned = _client(case).licenses.validate_by_key("lic-key")
    pinned = _client(case, product_id=PRODUCT).licenses.validate_by_key("lic-key")

    assert unpinned.meta.valid is True  # the signature is genuine; the pin is what rejects
    assert pinned.meta.valid is False
    assert pinned.meta.code is ValidationCode.PRODUCT_SCOPE_MISMATCH


def test_a_response_without_signature_headers_fails_when_required() -> None:
    case = json.loads(json.dumps(CASES["valid"]))
    case["response"]["headers"] = {}

    with pytest.raises(ResponseSignatureMissingError) as caught:
        _client(case, require=True).licenses.validate_by_key("lic-key")

    assert caught.value.code == "RESPONSE_SIGNATURE_MISSING"


def test_a_response_without_signature_headers_passes_through_when_not_required() -> None:
    case = json.loads(json.dumps(CASES["valid"]))
    case["response"]["headers"] = {}

    result = _client(case, require=False).licenses.validate_by_key("lic-key")

    assert result.meta.valid is True


def test_headers_with_no_key_set_configured_pass_through_unverified() -> None:
    # Not configured is not the same as configured-and-failing.
    result = _client(CASES["tampered_body_valid_flipped"], key_set=None).licenses.validate_by_key(
        "lic-key"
    )

    assert result.meta.valid is False  # the tampered body, unverified


def test_no_accept_header_is_sent_when_signing_is_not_configured() -> None:
    seen: list[httpx.Request] = []
    _client(CASES["valid"], key_set=None, seen=seen).licenses.validate_by_key("lic-key")

    assert "Tamga-Accept-Signature" not in seen[0].headers


def test_an_empty_key_set_cannot_verify_and_is_refused_rather_than_trusted() -> None:
    with pytest.raises(ResponseSignatureInvalidError):
        _client(CASES["valid"], key_set=SigningKeySet()).licenses.validate_by_key("lic-key")


def test_a_key_set_that_does_not_hold_the_signing_key_is_refused() -> None:
    other = SigningKeySet.from_public_keys([VECTORS["other_public_key_b64"]])

    with pytest.raises(ResponseSignatureInvalidError):
        _client(CASES["valid"], key_set=other).licenses.validate_by_key("lic-key")


def test_a_set_holding_the_key_among_others_verifies() -> None:
    both = SigningKeySet.from_public_keys(
        [VECTORS["other_public_key_b64"], VECTORS["public_key_b64"]]
    )

    assert _client(CASES["valid"], key_set=both).licenses.validate_by_key("lic-key").meta.valid


def _mutated(header: str, value: str) -> dict[str, Any]:
    case = json.loads(json.dumps(CASES["valid"]))
    case["response"]["headers"][header] = value
    return case


@pytest.mark.parametrize(
    ("header", "mutate"),
    [
        ("Signature-Input", lambda v: v.replace('alg="ed25519"', 'alg="rsa"')),
        ("Signature-Input", lambda v: v.replace('"@status" ', "")),
        ("Signature-Input", lambda v: v + ";extra=1"),
        ("Signature-Input", lambda v: v.replace("sig1=", "sig2=")),
        ("Signature-Input", lambda v: v.replace('keyid="fa2c5e76886abdef"', 'keyid="XYZ"')),
        ("Signature-Input", lambda v: v.replace("created=1764460800", "created=-1")),
        ("Signature", lambda v: v.replace("sig1=:", "sig2=:")),
        ("Signature", lambda v: v[:-3] + ":"),
        ("Content-Digest", lambda v: v.replace("sha-256", "sha-512")),
        ("Content-Digest", lambda v: v.replace(":", "", 1)),
    ],
)
def test_the_signature_headers_are_matched_strictly(header: str, mutate: Any) -> None:
    case = _mutated(header, mutate(CASES["valid"]["response"]["headers"][header]))

    with pytest.raises(ResponseSignatureInvalidError):
        _client(case).licenses.validate_by_key("lic-key")


def test_a_partial_set_of_signature_headers_counts_as_present_and_invalid() -> None:
    case = json.loads(json.dumps(CASES["valid"]))
    del case["response"]["headers"]["Signature"]

    with pytest.raises(ResponseSignatureInvalidError):
        _client(case, require=False).licenses.validate_by_key("lic-key")


def test_error_responses_are_not_verified_and_surface_their_own_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            404, json={"errors": [{"status": "404", "code": "NOT_FOUND", "detail": "x"}]}
        )

    config = TamgaConfig(
        account_id=ACCOUNT,
        host="api.example.test",
        default_auth=LicenseAuth("lic-key"),
        response_signing=ResponseSigning(key_set=KEY_SET, require=True),
        max_retries=0,
    )
    client = TamgaClient(config, transport=httpx.MockTransport(handler))

    with pytest.raises(NotFoundError):
        client.licenses.validate_by_key("lic-key")


def test_only_validation_endpoints_are_signed() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(
            200,
            json={"data": {"id": str(LICENSE), "type": "licenses", "attributes": {}}},
        )

    config = TamgaConfig(
        account_id=ACCOUNT,
        host="api.example.test",
        default_auth=LicenseAuth("lic-key"),
        response_signing=ResponseSigning(key_set=KEY_SET, require=True),
    )
    TamgaClient(config, transport=httpx.MockTransport(handler)).licenses.get(LICENSE)

    assert "Tamga-Accept-Signature" not in seen[0].headers


def test_the_nonce_is_fresh_per_request_and_well_formed() -> None:
    nonces = {new_nonce() for _ in range(50)}

    assert len(nonces) == 50
    assert all(len(n) == 32 for n in nonces)
    assert all(
        set(n) <= set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")
        for n in nonces
    )


def test_the_default_nonce_factory_is_used_when_none_is_injected() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"data": {}, "meta": {}})

    config = TamgaConfig(
        account_id=ACCOUNT,
        host="api.example.test",
        default_auth=LicenseAuth("lic-key"),
        response_signing=ResponseSigning(key_set=KEY_SET, require=False),
    )
    TamgaClient(config, transport=httpx.MockTransport(handler)).licenses.validate_by_key("k")
    TamgaClient(config, transport=httpx.MockTransport(handler)).licenses.validate_by_key("k")

    nonces = [r.headers["Tamga-Accept-Signature"] for r in seen]
    assert nonces[0] != nonces[1]
    assert all(n.startswith('algorithm="ed25519"; nonce="') for n in nonces)


def test_an_identity_encoding_is_requested_so_the_digest_covers_the_bytes_signed() -> None:
    seen: list[httpx.Request] = []
    _client(CASES["valid"], seen=seen).licenses.validate_by_key("lic-key")

    assert seen[0].headers["Accept-Encoding"] == "identity"
