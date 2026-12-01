"""Signed validation replies (contract A5, request-body binding), against the v2 golden vectors."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any
from uuid import UUID

import httpx
import pytest

from tamga.checkout.key_set import SigningKeySet
from tamga.client import TamgaClient, TamgaConfig, _request_with_retry
from tamga.errors import (
    NotFoundError,
    ResponseSignatureInvalidError,
    ResponseSignatureMissingError,
)
from tamga.models.license import LicenseScope
from tamga.models.validation import ValidationCode
from tamga.response_signing import ResponseSigning, new_nonce, request_digest
from tamga.transport import LicenseAuth

VECTORS = json.loads(
    (Path(__file__).parent / "fixtures" / "hardening" / "response-signature.json").read_text()
)
CASES = {case["name"]: case for case in VECTORS["cases"]}
ACCOUNT = "01936f3e-0000-7000-8000-00000000a001"
LICENSE = UUID("01936f3e-0000-7000-8000-00000000b001")
PRODUCT = VECTORS["expected_product_id"]
KEY = "TAMGA-VECTOR-KEY-0001"
KEY_SET = SigningKeySet.from_public_keys([VECTORS["public_key_b64"]])
ACCOUNT_PREFIX = f"/v1/accounts/{ACCOUNT}"

#: Which step of the contract's order failed, as the detail text names it.
STEP_TEXT = {
    "form": "Signature-Input form",
    "nonce": "(nonce)",
    "content_digest": "content digest",
    "signature": "(signature)",
    "skew": "created is not close",
}


def _nonce_of(case: dict[str, Any]) -> str:
    accept = case["request"]["headers"]["Tamga-Accept-Signature"]
    return accept.split('nonce="')[1].rstrip('"')


def _config(
    case: dict[str, Any],
    *,
    require: bool = True,
    key_set: SigningKeySet | None = KEY_SET,
    product_id: str | None = None,
) -> TamgaConfig:
    signing = (
        ResponseSigning(key_set=key_set, require=require, nonce_factory=lambda: _nonce_of(case))
        if key_set is not None
        else None
    )
    return TamgaConfig(
        account_id=ACCOUNT,
        host="api.example.test",
        default_auth=LicenseAuth(KEY),
        response_signing=signing,
        product_id=product_id,
        max_retries=0,
    )


def _transport(case: dict[str, Any], seen: list[httpx.Request]) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        response = case["response"]
        return httpx.Response(
            response["status"], content=response["body"].encode(), headers=response["headers"]
        )

    return httpx.MockTransport(handler)


def _send_vector_request(
    case: dict[str, Any], seen: list[httpx.Request], **config: Any
) -> httpx.Response:
    """Send exactly the request the vector describes, body bytes verbatim, and verify the reply."""
    cfg = _config(case, **config)
    client = TamgaClient(cfg, transport=_transport(case, seen))
    body = case["request"]["body"]
    path = case["request"]["path"]
    assert path.startswith(ACCOUNT_PREFIX)
    return _request_with_retry(
        client._http,
        cfg,
        case["request"]["method"],
        path[len(ACCOUNT_PREFIX) :],
        json_body=None,
        params={},
        headers={"Content-Type": "application/vnd.api+json"} if body is not None else {},
        raw_body=body.encode() if body is not None else None,
    )


def test_the_vector_file_is_version_2_with_the_eleven_agreed_cases() -> None:
    # A parametrised test over an emptied list passes vacuously; pin the file's shape.
    assert VECTORS["version"] == 2
    assert list(CASES) == [
        "valid_validate_key_with_body",
        "valid_validate_by_id_with_body",
        "valid_quick_validate_no_body_flat_reply",
        "tampered_body_valid_flipped",
        "replayed_with_other_request_nonce",
        "replayed_on_other_path",
        "created_far_from_meta_ts",
        "valid_but_other_product",
        "stripped_request_body",
        "downgrade_4_component_reply_to_request_with_body",
        "five_component_reply_to_request_without_body",
    ]
    assert VECTORS["kid"] == "fa2c5e76886abdef"


@pytest.mark.parametrize("name", list(CASES))
def test_vector_outcomes(name: str) -> None:
    case = CASES[name]
    outcome = case["outcome"]
    seen: list[httpx.Request] = []

    if outcome["verification"] == "OK":
        response = _send_vector_request(case, seen)
        assert response.status_code == 200
    else:
        with pytest.raises(ResponseSignatureInvalidError) as caught:
            _send_vector_request(case, seen)
        assert caught.value.code == "RESPONSE_SIGNATURE_INVALID"
        assert STEP_TEXT[outcome["failed_step"]] in caught.value.detail, outcome["failed_step"]
        # The reply body must never be echoed into the error.
        assert case["response"]["body"] not in str(caught.value)

    # The SDK sent the case's body verbatim and the case's nonce.
    expected_body = case["request"]["body"]
    assert seen[0].content == (expected_body.encode() if expected_body is not None else b"")
    assert (
        seen[0].headers["Tamga-Accept-Signature"]
        == case["request"]["headers"]["Tamga-Accept-Signature"]
    )


def test_the_recomputed_request_digest_matches_the_vectors_signature_base() -> None:
    case = CASES["valid_validate_key_with_body"]
    digest_line = [
        line
        for line in case["signature_base"].split("\n")
        if line.startswith('"content-digest";req: ')
    ][0]

    assert digest_line.split(": ", 1)[1] == request_digest(case["request"]["body"].encode())
    assert digest_line.split(": ", 1)[1] == (
        "sha-256=:"
        + base64.b64encode(hashlib.sha256(case["request"]["body"].encode()).digest()).decode()
        + ":"
    )


def test_validate_by_key_sends_the_vector_body_byte_for_byte() -> None:
    case = CASES["valid_validate_key_with_body"]
    seen: list[httpx.Request] = []
    client = TamgaClient(_config(case), transport=_transport(case, seen))

    result = client.licenses.validate_by_key(
        KEY, scope=LicenseScope(product=UUID(PRODUCT), fingerprint="f" * 64)
    )

    assert seen[0].content == case["request"]["body"].encode()
    assert result.meta.valid is True
    assert result.meta.code is ValidationCode.VALID


def test_quick_validate_is_the_four_component_form_with_a_flat_reply() -> None:
    case = CASES["valid_quick_validate_no_body_flat_reply"]
    seen: list[httpx.Request] = []
    client = TamgaClient(_config(case), transport=_transport(case, seen))

    result = client.licenses.quick_validate(LICENSE)

    assert seen[0].method == "GET"
    assert seen[0].content == b""
    assert '"content-digest";req' not in case["response"]["headers"]["Signature-Input"]
    assert result.meta.valid is True
    assert result.license is None


def test_vector_valid_signature_for_the_wrong_product_is_flipped_by_the_assertion() -> None:
    case = CASES["valid_but_other_product"]
    assert case["outcome"]["verification"] == "OK"
    assert case["outcome"]["client_scope_assertion"] == "PRODUCT_SCOPE_MISMATCH"
    seen: list[httpx.Request] = []
    client = TamgaClient(_config(case, product_id=PRODUCT), transport=_transport(case, seen))

    result = client.licenses.validate_by_key(
        KEY, scope=LicenseScope(product=UUID(PRODUCT), fingerprint="f" * 64)
    )

    assert seen[0].content == case["request"]["body"].encode()
    assert result.meta.valid is False  # the signature is genuine; the assertion is what refuses
    assert result.meta.code is ValidationCode.PRODUCT_SCOPE_MISMATCH


def test_a_reply_without_signature_headers_fails_when_required() -> None:
    case = json.loads(json.dumps(CASES["valid_validate_key_with_body"]))
    case["response"]["headers"] = {}

    with pytest.raises(ResponseSignatureMissingError) as caught:
        _send_vector_request(case, [], require=True)

    assert caught.value.code == "RESPONSE_SIGNATURE_MISSING"


def test_a_reply_without_signature_headers_passes_through_when_not_required() -> None:
    case = json.loads(json.dumps(CASES["valid_validate_key_with_body"]))
    case["response"]["headers"] = {}

    assert _send_vector_request(case, [], require=False).status_code == 200


def test_headers_with_no_key_set_configured_pass_through_unverified() -> None:
    case = CASES["tampered_body_valid_flipped"]

    assert _send_vector_request(case, [], key_set=None).status_code == 200


def test_no_accept_header_is_sent_when_signing_is_not_configured() -> None:
    seen: list[httpx.Request] = []
    _send_vector_request(CASES["valid_validate_key_with_body"], seen, key_set=None)

    assert "Tamga-Accept-Signature" not in seen[0].headers


def test_an_empty_key_set_cannot_verify_and_is_refused_rather_than_trusted() -> None:
    with pytest.raises(ResponseSignatureInvalidError):
        _send_vector_request(CASES["valid_validate_key_with_body"], [], key_set=SigningKeySet())


def test_a_key_set_that_does_not_hold_the_signing_key_is_refused() -> None:
    other = SigningKeySet.from_public_keys([VECTORS["other_public_key_b64"]])

    with pytest.raises(ResponseSignatureInvalidError):
        _send_vector_request(CASES["valid_validate_key_with_body"], [], key_set=other)


def test_a_set_holding_the_key_among_others_verifies() -> None:
    both = SigningKeySet.from_public_keys(
        [VECTORS["other_public_key_b64"], VECTORS["public_key_b64"]]
    )

    assert _send_vector_request(CASES["valid_validate_key_with_body"], [], key_set=both)


def _mutated(name: str, header: str, value: str) -> dict[str, Any]:
    case = json.loads(json.dumps(CASES[name]))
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
        ("Signature-Input", lambda v: v + "\n"),
        ("Signature", lambda v: v.replace("sig1=:", "sig2=:")),
        ("Signature", lambda v: v[:-3] + ":"),
        ("Signature", lambda v: v + "\n"),
        ("Content-Digest", lambda v: v.replace("sha-256", "sha-512")),
        ("Content-Digest", lambda v: v.replace(":", "", 1)),
    ],
)
def test_the_signature_headers_are_matched_strictly(header: str, mutate: Any) -> None:
    value = CASES["valid_validate_key_with_body"]["response"]["headers"][header]
    case = _mutated("valid_validate_key_with_body", header, mutate(value))

    with pytest.raises(ResponseSignatureInvalidError):
        _send_vector_request(case, [])


def test_a_partial_set_of_signature_headers_counts_as_present_and_invalid() -> None:
    case = json.loads(json.dumps(CASES["valid_validate_key_with_body"]))
    del case["response"]["headers"]["Signature"]

    with pytest.raises(ResponseSignatureInvalidError):
        _send_vector_request(case, [], require=False)


def test_the_request_digest_is_never_read_from_the_response() -> None:
    # A hostile relay can add any header it likes: a response `Content-Digest`-style header
    # claiming a digest of the stripped body must not be consulted.
    case = json.loads(json.dumps(CASES["stripped_request_body"]))
    case["response"]["headers"]["Content-Digest-Req"] = request_digest(b'{"key":"X"}')

    with pytest.raises(ResponseSignatureInvalidError) as caught:
        _send_vector_request(case, [])

    assert "(signature)" in caught.value.detail


def test_error_responses_without_headers_are_not_verified_and_surface_their_own_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            404, json={"errors": [{"status": "404", "code": "NOT_FOUND", "detail": "x"}]}
        )

    config = TamgaConfig(
        account_id=ACCOUNT,
        host="api.example.test",
        default_auth=LicenseAuth(KEY),
        response_signing=ResponseSigning(key_set=KEY_SET, require=True),
        max_retries=0,
    )
    client = TamgaClient(config, transport=httpx.MockTransport(handler))

    with pytest.raises(NotFoundError):
        client.licenses.validate_by_key(KEY)


def test_an_error_response_that_carries_bad_signature_headers_is_still_refused() -> None:
    case = json.loads(json.dumps(CASES["valid_validate_key_with_body"]))
    case["response"]["status"] = 403
    case["response"]["body"] = json.dumps({"errors": [{"status": "403", "code": "FORBIDDEN"}]})

    with pytest.raises(ResponseSignatureInvalidError):
        _send_vector_request(case, [])


def test_a_validly_signed_error_response_without_a_timestamp_surfaces_its_own_error() -> None:
    # Sign an error envelope ourselves (our own key) and check it is accepted as signed, so the
    # caller gets the typed error and not a spurious signature failure.
    from cryptography.hazmat.primitives.asymmetric import ed25519

    private = ed25519.Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33)))
    case = json.loads(json.dumps(CASES["valid_validate_key_with_body"]))
    body = json.dumps({"errors": [{"status": "403", "code": "FORBIDDEN"}]}).encode()
    digest = request_digest(body)
    params = case["response"]["headers"]["Signature-Input"].split("sig1=", 1)[1]
    base = "\n".join(
        [
            '"@status": 403',
            f'"content-digest": {digest}',
            '"@method";req: POST',
            f'"@path";req: {case["request"]["path"]}',
            f'"content-digest";req: {request_digest(case["request"]["body"].encode())}',
            f'"@signature-params": {params}',
        ]
    )
    case["response"].update(status=403, body=body.decode())
    case["response"]["headers"] = {
        "Content-Digest": digest,
        "Signature-Input": "sig1=" + params,
        "Signature": "sig1=:" + base64.b64encode(private.sign(base.encode())).decode() + ":",
    }
    cfg = _config(case)
    client = TamgaClient(cfg, transport=_transport(case, []))

    response = _request_with_retry(
        client._http,
        cfg,
        "POST",
        case["request"]["path"][len(ACCOUNT_PREFIX) :],
        json_body=None,
        params={},
        headers={},
        raw_body=case["request"]["body"].encode(),
    )

    assert response.status_code == 403


def test_only_validation_endpoints_are_signed() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(
            200, json={"data": {"id": str(LICENSE), "type": "licenses", "attributes": {}}}
        )

    config = TamgaConfig(
        account_id=ACCOUNT,
        host="api.example.test",
        default_auth=LicenseAuth(KEY),
        response_signing=ResponseSigning(key_set=KEY_SET, require=True),
    )
    TamgaClient(config, transport=httpx.MockTransport(handler)).licenses.get(LICENSE)

    assert "Tamga-Accept-Signature" not in seen[0].headers


def test_the_nonce_is_fresh_per_request_and_well_formed() -> None:
    nonces = {new_nonce() for _ in range(50)}

    assert len(nonces) == 50
    assert all(len(n) == 32 for n in nonces)
    allowed = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")
    assert all(set(n) <= allowed for n in nonces)


def test_the_default_nonce_factory_is_used_when_none_is_injected() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"data": {}, "meta": {}})

    config = TamgaConfig(
        account_id=ACCOUNT,
        host="api.example.test",
        default_auth=LicenseAuth(KEY),
        response_signing=ResponseSigning(key_set=KEY_SET, require=False),
    )
    client = TamgaClient(config, transport=httpx.MockTransport(handler))
    client.licenses.validate_by_key("k")
    client.licenses.validate_by_key("k")

    nonces = [r.headers["Tamga-Accept-Signature"] for r in seen]
    assert nonces[0] != nonces[1]
    assert all(n.startswith('algorithm="ed25519"; nonce="') for n in nonces)


def test_an_identity_encoding_is_requested_so_the_digest_covers_the_bytes_signed() -> None:
    seen: list[httpx.Request] = []
    _send_vector_request(CASES["valid_validate_key_with_body"], seen)

    assert seen[0].headers["Accept-Encoding"] == "identity"
    assert "Content-Encoding" not in seen[0].headers


def test_a_retried_request_resends_the_same_bytes_with_a_fresh_nonce() -> None:
    case = CASES["valid_validate_key_with_body"]
    seen: list[httpx.Request] = []
    nonces = iter(["N" * 32, _nonce_of(case)])

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if len(seen) == 1:
            return httpx.Response(429, headers={"Retry-After": "0"}, json={"errors": []})
        response = case["response"]
        return httpx.Response(
            response["status"], content=response["body"].encode(), headers=response["headers"]
        )

    cfg = TamgaConfig(
        account_id=ACCOUNT,
        host="api.example.test",
        default_auth=LicenseAuth(KEY),
        response_signing=ResponseSigning(
            key_set=KEY_SET, require=True, nonce_factory=lambda: next(nonces)
        ),
        max_retries=1,
    )
    client = TamgaClient(cfg, transport=httpx.MockTransport(handler))

    client.licenses.validate_by_key(
        KEY, scope=LicenseScope(product=UUID(PRODUCT), fingerprint="f" * 64)
    )

    assert seen[0].content == seen[1].content == case["request"]["body"].encode()
    assert seen[0].headers["Tamga-Accept-Signature"] != seen[1].headers["Tamga-Accept-Signature"]


def test_a_content_coded_reply_to_a_signed_request_is_refused() -> None:
    # The server never content-codes a signed reply, and the digest covers the bytes on the wire.
    # httpx would transparently decode a gzip body, so the bytes hashed would not be the bytes
    # signed: a coded reply cannot be authentic and must not be "verified" after decoding.
    import gzip

    case = json.loads(json.dumps(CASES["valid_validate_key_with_body"]))
    original = case["response"]["body"].encode()

    def handler(request: httpx.Request) -> httpx.Response:
        headers = dict(case["response"]["headers"])
        headers["Content-Encoding"] = "gzip"
        return httpx.Response(200, content=gzip.compress(original), headers=headers)

    cfg = _config(case)
    client = TamgaClient(cfg, transport=httpx.MockTransport(handler))

    with pytest.raises(ResponseSignatureInvalidError) as caught:
        _request_with_retry(
            client._http,
            cfg,
            "POST",
            case["request"]["path"][len(ACCOUNT_PREFIX) :],
            json_body=None,
            params={},
            headers={},
            raw_body=case["request"]["body"].encode(),
        )

    assert "content-coding" in caught.value.detail
