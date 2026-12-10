"""Signed validation replies (body envelope, request-body binding), against the ML-DSA-87 vectors.

⚠️ Crypto-bearing — changes here require a mandatory security-reviewer pass.

The vectors are vendored from the API under ``tests/fixtures/ml_dsa/`` (see its PROVENANCE.md).
``response.envelope`` is the wire body; ``response.body`` is the original body it carries.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
from datetime import datetime, timezone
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
from tamga.models.signing_key import ACTIVE_STATUS, RETIRED_STATUS, SigningKey
from tamga.models.validation import ValidationCode
from tamga.response_signing import ResponseSigning, new_nonce, request_digest
from tamga.transport import LicenseAuth
from tests.ml_dsa_support import load_ml_dsa

FIXTURES = Path(__file__).parent / "fixtures" / "ml_dsa"
VECTORS = json.loads((FIXTURES / "response-signature.json").read_text())
WRONG_CONTEXT = json.loads((FIXTURES / "ml_dsa_vectors.json").read_text())["wrong_context"]
CASES = {case["name"]: case for case in VECTORS["cases"]}
ACCOUNT = "01936f3e-0000-7000-8000-00000000a001"
LICENSE = UUID("01936f3e-0000-7000-8000-00000000b001")
PRODUCT = VECTORS["expected_product_id"]
KEY = "TAMGA-VECTOR-KEY-0001"
KEY_SET = SigningKeySet.from_public_keys([VECTORS["public_key_b64"]])
ACCOUNT_PREFIX = f"/v1/accounts/{ACCOUNT}"
PRIVATE = load_ml_dsa(VECTORS["private_key_pkcs8_b64"])

#: Which step of the contract's order failed, as the detail text names it.
STEP_TEXT = {
    "form": "(form)",
    "nonce": "(nonce)",
    "content_digest": "(content digest)",
    "signature": "(signature)",
    "skew": "created is not close",
}


def _copy(case: dict[str, Any]) -> dict[str, Any]:
    copied: dict[str, Any] = json.loads(json.dumps(case))
    return copied


def _nonce_of(case: dict[str, Any]) -> str:
    accept = case["request"]["headers"]["Tamga-Accept-Signature"]
    return str(accept.split('nonce="')[1].rstrip('"'))


def _signed(case: dict[str, Any]) -> dict[str, str]:
    signed: dict[str, str] = json.loads(case["response"]["envelope"])["meta"]["signed"]
    return signed


def _with_signed(case: dict[str, Any], **changes: str) -> dict[str, Any]:
    mutated = _copy(case)
    signed = {**_signed(case), **changes}
    mutated["response"]["envelope"] = json.dumps({"meta": {"signed": signed}})
    return mutated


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
            response["status"],
            content=response["envelope"].encode(),
            headers={"Content-Type": "application/vnd.api+json"},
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


def test_the_vector_file_is_version_4_with_the_eleven_agreed_cases() -> None:
    # A parametrised test over an emptied list passes vacuously; pin the file's shape.
    assert VECTORS["version"] == 4
    assert VECTORS["algorithm"] == "ml-dsa-87"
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
    assert VECTORS["kid"] == "b3ff80b967190625"
    assert KEY_SET.kids == (VECTORS["kid"],)


@pytest.mark.parametrize("name", list(CASES))
def test_vector_outcomes(name: str) -> None:
    case = CASES[name]
    outcome = case["outcome"]
    seen: list[httpx.Request] = []

    if outcome["verification"] == "OK":
        response = _send_vector_request(case, seen)
        assert response.status_code == 200
        # The caller gets the original body, never the envelope.
        assert response.content == case["response"]["body"].encode()
    else:
        with pytest.raises(ResponseSignatureInvalidError) as caught:
            _send_vector_request(case, seen)
        assert caught.value.code == "RESPONSE_SIGNATURE_INVALID"
        assert STEP_TEXT[outcome["failed_step"]] in caught.value.detail, outcome["failed_step"]
        # Neither the envelope nor the inner body may be echoed into the error.
        assert case["response"]["body"] not in str(caught.value)
        assert _signed(case)["body"] not in str(caught.value)

    # The SDK sent the case's body verbatim and the case's nonce.
    expected_body = case["request"]["body"]
    assert seen[0].content == (expected_body.encode() if expected_body is not None else b"")
    assert (
        seen[0].headers["Tamga-Accept-Signature"]
        == case["request"]["headers"]["Tamga-Accept-Signature"]
    )


def test_the_envelope_body_is_the_base64_of_the_original_body() -> None:
    for case in CASES.values():
        assert base64.b64decode(_signed(case)["body"]) == case["response"]["body"].encode()


def test_the_recomputed_request_digest_matches_the_vectors_signature_base() -> None:
    case = CASES["valid_validate_key_with_body"]
    digest_line = [
        line
        for line in case["signature_base"].split("\n")
        if line.startswith('"content-digest";req: ')
    ][0]

    assert digest_line.split(": ", 1)[1] == request_digest(case["request"]["body"].encode())
    assert digest_line.split(": ", 1)[1] == (
        "sha-512=:"
        + base64.b64encode(hashlib.sha512(case["request"]["body"].encode()).digest()).decode()
        + ":"
    )


def test_a_response_signed_under_the_offline_proof_context_is_refused() -> None:
    (case,) = WRONG_CONTEXT["validation_responses"]
    assert case["outcome"]["failed_step"] == "signature"

    with pytest.raises(ResponseSignatureInvalidError) as caught:
        _send_vector_request(case, [])

    assert "(signature)" in caught.value.detail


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
    assert result.license is not None
    assert str(result.license.id) == str(LICENSE)


def test_quick_validate_is_the_four_component_form_with_a_flat_reply() -> None:
    case = CASES["valid_quick_validate_no_body_flat_reply"]
    seen: list[httpx.Request] = []
    client = TamgaClient(_config(case), transport=_transport(case, seen))

    result = client.licenses.quick_validate(LICENSE)

    assert seen[0].method == "GET"
    assert seen[0].content == b""
    assert '"content-digest";req' not in _signed(case)["signature_input"]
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


def _unsigned(case: dict[str, Any]) -> dict[str, Any]:
    unsigned = _copy(case)
    unsigned["response"]["envelope"] = case["response"]["body"]
    return unsigned


def test_an_unsigned_reply_fails_when_required() -> None:
    case = _unsigned(CASES["valid_validate_key_with_body"])

    with pytest.raises(ResponseSignatureMissingError) as caught:
        _send_vector_request(case, [], require=True)

    assert caught.value.code == "RESPONSE_SIGNATURE_MISSING"


def test_an_unsigned_reply_passes_through_when_not_required() -> None:
    case = _unsigned(CASES["valid_validate_key_with_body"])

    response = _send_vector_request(case, [], require=False)

    assert response.content == case["response"]["body"].encode()


def test_a_wrongly_signed_reply_is_refused_even_when_not_required() -> None:
    with pytest.raises(ResponseSignatureInvalidError):
        _send_vector_request(CASES["tampered_body_valid_flipped"], [], require=False)


def test_with_no_signing_configured_the_reply_is_not_touched() -> None:
    case = CASES["valid_validate_key_with_body"]

    response = _send_vector_request(case, [], key_set=None)

    assert response.content == case["response"]["envelope"].encode()


def test_no_accept_header_is_sent_when_signing_is_not_configured() -> None:
    seen: list[httpx.Request] = []
    _send_vector_request(CASES["valid_validate_key_with_body"], seen, key_set=None)

    assert "Tamga-Accept-Signature" not in seen[0].headers


def test_an_empty_key_set_cannot_verify_and_is_refused_rather_than_trusted() -> None:
    with pytest.raises(ResponseSignatureInvalidError) as caught:
        _send_vector_request(CASES["valid_validate_key_with_body"], [], key_set=SigningKeySet())

    assert "unknown keyid" in caught.value.detail


def test_a_key_set_that_does_not_hold_the_signing_key_is_refused() -> None:
    other = SigningKeySet.from_public_keys([VECTORS["other_public_key_b64"]])

    with pytest.raises(ResponseSignatureInvalidError):
        _send_vector_request(CASES["valid_validate_key_with_body"], [], key_set=other)


def test_a_set_holding_the_key_among_others_verifies() -> None:
    both = SigningKeySet.from_public_keys(
        [VECTORS["other_public_key_b64"], VECTORS["public_key_b64"]]
    )

    assert _send_vector_request(CASES["valid_validate_key_with_body"], [], key_set=both)


def test_only_the_key_named_by_keyid_is_tried() -> None:
    """A genuine signature under a key in the set must still fail if `keyid` names another key.

    Re-signs the vector under the vector key but labels it with the other key's `kid`: a
    verifier that tries every key would accept it.
    """
    other_b64 = VECTORS["other_public_key_b64"]
    both = SigningKeySet.from_public_keys([other_b64, VECTORS["public_key_b64"]])
    other_kid = both.keys[0].kid
    case = CASES["valid_validate_key_with_body"]
    signed = _signed(case)
    params = signed["signature_input"].split("sig1=", 1)[1].replace(VECTORS["kid"], other_kid)
    base = case["signature_base"].rsplit("\n", 1)[0] + f'\n"@signature-params": {params}'
    mutated = _with_signed(
        case,
        signature_input="sig1=" + params,
        signature="sig1=:" + base64.b64encode(PRIVATE.sign_response(base.encode())).decode() + ":",
    )

    with pytest.raises(ResponseSignatureInvalidError) as caught:
        _send_vector_request(mutated, [], key_set=both)

    assert "(signature)" in caught.value.detail


#: `signature_input` mutations the form check alone must refuse.
FORM_MUTATIONS = {
    "alg_ed25519": lambda v: v.replace('alg="ml-dsa-87"', 'alg="ed25519"'),
    "alg_p384": lambda v: v.replace('alg="ml-dsa-87"', 'alg="ecdsa-p384-sha384"'),
    "component_dropped": lambda v: v.replace('"@status" ', ""),
    "extra_parameter": lambda v: v + ";extra=1",
    "label_sig2": lambda v: v.replace("sig1=", "sig2="),
    "keyid_not_hex": lambda v: v.replace('keyid="b3ff80b967190625"', 'keyid="XYZ"'),
    "created_negative": lambda v: v.replace("created=1764460800", "created=-1"),
    # A non-ASCII digit: `\d` would accept it (and `int()` would read it), `[0-9]` must not.
    "created_arabic_indic_digit": lambda v: v.replace("created=1764460800", "created=176446080٠"),
    # `re.match` would accept a trailing newline or suffix; `re.fullmatch` must not.
    "trailing_newline": lambda v: v + "\n",
    "trailing_junk": lambda v: v + "x",
}


@pytest.mark.parametrize(
    ("member", "mutate"),
    [
        *(("signature_input", mutate) for mutate in FORM_MUTATIONS.values()),
        ("signature", lambda v: v.replace("sig1=:", "sig2=:")),
        ("signature", lambda v: v[:-6] + ":"),
        ("signature", lambda v: v[:-1]),
        ("signature", lambda v: v + "\n"),
        ("signature", lambda v: "sig1=:" + base64.b64encode(b"\x00" * 4626).decode() + ":"),
        ("content_digest", lambda v: v.replace("sha-512", "sha-256")),
        ("content_digest", lambda v: v.replace(":", "", 1)),
        ("body", lambda v: v[:-1]),
        ("body", lambda v: v + "!"),
    ],
)
def test_the_envelope_members_are_matched_strictly(member: str, mutate: Any) -> None:
    case = CASES["valid_validate_key_with_body"]
    mutated = _with_signed(case, **{member: mutate(_signed(case)[member])})

    with pytest.raises(ResponseSignatureInvalidError) as caught:
        _send_vector_request(mutated, [], require=False)

    if member == "signature_input":
        assert STEP_TEXT["form"] in caught.value.detail


def _resigned(
    case: dict[str, Any],
    *,
    inner: bytes | None = None,
    signature_input: str | None = None,
) -> dict[str, Any]:
    """The case with its body and/or ``signature_input`` replaced and genuinely re-signed.

    The signature base is rebuilt the way the server builds it, so the only thing
    that can refuse the result is a check on what was replaced.
    """
    signed = _signed(case)
    lines = case["signature_base"].split("\n")
    changes: dict[str, str] = {}
    if inner is not None:
        digest = request_digest(inner)
        lines[1] = f'"content-digest": {digest}'
        changes["body"] = base64.b64encode(inner).decode()
        changes["content_digest"] = digest
    if signature_input is not None:
        lines[-1] = f'"@signature-params": {signature_input[len("sig1=") :]}'
        changes["signature_input"] = signature_input
    else:
        assert lines[-1] == f'"@signature-params": {signed["signature_input"][len("sig1=") :]}'
    signature = PRIVATE.sign_response("\n".join(lines).encode())
    changes["signature"] = "sig1=:" + base64.b64encode(signature).decode() + ":"
    return _with_signed(case, **changes)


@pytest.mark.parametrize("mutate", list(FORM_MUTATIONS.values()), ids=list(FORM_MUTATIONS))
def test_a_genuinely_signed_off_form_signature_input_is_refused_by_the_form_check(
    mutate: Any,
) -> None:
    """Re-signed over the mutated parameters, so nonce, digest and signature all pass.

    Loosening the form check (`fullmatch` to `match`, `[0-9]` to `\\d`) lets one of
    these through, which is what this test is for.
    """
    case = CASES["valid_validate_key_with_body"]
    mutated = _resigned(case, signature_input=mutate(_signed(case)["signature_input"]))

    with pytest.raises(ResponseSignatureInvalidError) as caught:
        _send_vector_request(mutated, [])

    assert STEP_TEXT["form"] in caught.value.detail


def test_the_resigning_helper_alone_does_not_refuse_a_reply() -> None:
    """Without this, the form test above would pass on a helper that breaks every reply."""
    case = CASES["valid_validate_key_with_body"]
    resigned = _resigned(case, signature_input=_signed(case)["signature_input"])

    assert _send_vector_request(resigned, []).content == case["response"]["body"].encode()


def test_a_reply_signed_by_a_retired_key_is_refused() -> None:
    """A reply is live and always signed with the active key; a retired one never verifies it."""
    case = CASES["valid_validate_key_with_body"]
    retired = SigningKeySet(
        [
            SigningKey(
                kid=VECTORS["kid"], public_key=VECTORS["public_key_b64"], status=RETIRED_STATUS
            )
        ]
    )

    with pytest.raises(ResponseSignatureInvalidError) as caught:
        _send_vector_request(case, [], key_set=retired)

    assert "retired" in caught.value.detail


@pytest.mark.parametrize(
    ("status", "retired"),
    [
        pytest.param("Active", None, id="status_cased"),
        pytest.param("revoked", None, id="status_unknown"),
        pytest.param("", None, id="status_missing"),
        pytest.param(
            ACTIVE_STATUS,
            datetime(2026, 9, 1, tzinfo=timezone.utc),
            id="active_with_retired_value",
        ),
    ],
)
def test_a_reply_signed_by_a_key_that_is_not_live_is_refused(
    status: str, retired: datetime | None
) -> None:
    """Liveness is an allowlist: only status exactly "active" with no `retired` value."""
    case = CASES["valid_validate_key_with_body"]
    key_set = SigningKeySet(
        [
            SigningKey(
                kid=VECTORS["kid"],
                public_key=VECTORS["public_key_b64"],
                status=status,
                retired=retired,
            )
        ]
    )

    with pytest.raises(ResponseSignatureInvalidError) as caught:
        _send_vector_request(case, [], key_set=key_set)

    assert "not active" in caught.value.detail


def test_a_pinned_public_key_is_live() -> None:
    case = CASES["valid_validate_key_with_body"]
    pinned = SigningKeySet.from_public_keys([VECTORS["public_key_b64"]])

    assert _send_vector_request(case, [], key_set=pinned).content == (
        case["response"]["body"].encode()
    )


def test_the_same_key_marked_active_verifies_the_reply() -> None:
    case = CASES["valid_validate_key_with_body"]
    active = SigningKeySet(
        [SigningKey(kid=VECTORS["kid"], public_key=VECTORS["public_key_b64"], status=ACTIVE_STATUS)]
    )

    assert _send_vector_request(case, [], key_set=active).content == (
        case["response"]["body"].encode()
    )


#: An integer past Python's string-conversion limit makes `json.loads` raise a bare ValueError.
HUGE_NUMBER = "1" * 5000


@pytest.mark.parametrize("require", [True, False])
def test_an_unparsable_huge_number_wire_body_is_not_a_crash(require: bool) -> None:
    case = _envelope_case('{"meta":{"valid":true,"n":' + HUGE_NUMBER + "}}")

    if require:
        with pytest.raises(ResponseSignatureMissingError):
            _send_vector_request(case, [])
    else:
        # An unparsable body is not an envelope; with `require` off it is passed through
        # unverified, exactly as any other unsigned reply.
        response = _send_vector_request(case, [], require=False)
        assert response.content == case["response"]["envelope"].encode()


def test_a_signed_inner_body_with_a_huge_number_is_refused_not_raised() -> None:
    case = CASES["valid_validate_key_with_body"]
    inner = b'{"data":null,"meta":{"ts":"2025-11-30T00:00:00Z","n":' + HUGE_NUMBER.encode() + b"}}"

    with pytest.raises(ResponseSignatureInvalidError) as caught:
        _send_vector_request(_resigned(case, inner=inner), [])

    assert "no timestamp" in caught.value.detail


@pytest.mark.parametrize("constant", ["NaN", "Infinity", "-Infinity"])
def test_a_non_standard_constant_in_the_wire_body_is_not_an_envelope(constant: str) -> None:
    envelope = '{"meta":{"signed":' + _good_signed_json() + '},"x":' + constant + "}"

    with pytest.raises(ResponseSignatureMissingError):
        _send_vector_request(_envelope_case(envelope), [])


def _envelope_case(envelope: str) -> dict[str, Any]:
    case = _copy(CASES["valid_validate_key_with_body"])
    case["response"]["envelope"] = envelope
    return case


def _good_signed_json() -> str:
    return json.dumps(_signed(CASES["valid_validate_key_with_body"]))


@pytest.mark.parametrize(
    "envelope",
    [
        # An unsigned `data` / `meta.valid` beside a genuine envelope.
        '{"meta":{"signed":%s},"data":{"type":"licenses"}}',
        '{"meta":{"signed":%s,"valid":true}}',
        '{"meta":{"signed":%s},"meta":{"signed":%s}}',
        '{"meta":{"signed":%s,"signed":%s}}',
        '{"meta":{"signed":"not an object"}}',
        '{"meta":{"signed":null}}',
        "[%s]",
    ],
)
def test_a_padded_or_duplicated_envelope_is_refused(envelope: str) -> None:
    signed = _good_signed_json()
    case = _envelope_case(envelope.replace("%s", signed))

    with pytest.raises((ResponseSignatureInvalidError, ResponseSignatureMissingError)):
        _send_vector_request(case, [], require=True)


@pytest.mark.parametrize("extra", ['"x":1', '"body":"QQ=="'])
def test_an_extra_or_duplicated_member_inside_signed_is_refused(extra: str) -> None:
    signed = _good_signed_json()
    case = _envelope_case('{"meta":{"signed":' + signed[:-1] + "," + extra + "}}}")

    with pytest.raises(ResponseSignatureInvalidError) as caught:
        _send_vector_request(case, [], require=False)

    assert "(envelope shape)" in caught.value.detail


@pytest.mark.parametrize("missing", ["body", "content_digest", "signature_input", "signature"])
def test_a_missing_member_inside_signed_is_refused(missing: str) -> None:
    signed = json.loads(_good_signed_json())
    del signed[missing]
    case = _envelope_case(json.dumps({"meta": {"signed": signed}}))

    with pytest.raises(ResponseSignatureInvalidError):
        _send_vector_request(case, [], require=False)


def test_a_non_string_member_inside_signed_is_refused() -> None:
    signed = json.loads(_good_signed_json())
    signed["body"] = 1
    case = _envelope_case(json.dumps({"meta": {"signed": signed}}))

    with pytest.raises(ResponseSignatureInvalidError):
        _send_vector_request(case, [], require=False)


def test_the_request_digest_is_never_read_from_the_response() -> None:
    # A hostile relay can add any header it likes: a digest of the stripped body offered
    # beside the reply must not be consulted.
    case = _copy(CASES["stripped_request_body"])
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(
            200,
            content=case["response"]["envelope"].encode(),
            headers={"Content-Digest": request_digest(b'{"key":"X"}')},
        )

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

    assert "(signature)" in caught.value.detail


def test_a_signed_body_without_a_timestamp_is_refused() -> None:
    case = CASES["valid_validate_key_with_body"]
    inner = b'{"data":null,"meta":{"valid":true}}'
    digest = request_digest(inner)
    signed = _signed(case)
    params = signed["signature_input"].split("sig1=", 1)[1]
    lines = case["signature_base"].split("\n")
    lines[1] = f'"content-digest": {digest}'
    base = "\n".join(lines)
    assert lines[-1] == f'"@signature-params": {params}'
    mutated = _with_signed(
        case,
        body=base64.b64encode(inner).decode(),
        content_digest=digest,
        signature="sig1=:" + base64.b64encode(PRIVATE.sign_response(base.encode())).decode() + ":",
    )

    with pytest.raises(ResponseSignatureInvalidError) as caught:
        _send_vector_request(mutated, [])

    assert "no timestamp" in caught.value.detail


def test_a_resigned_vector_verifies_which_proves_the_helper_matches_the_server() -> None:
    case = CASES["valid_validate_key_with_body"]
    resigned = _with_signed(
        case,
        signature="sig1=:"
        + base64.b64encode(PRIVATE.sign_response(case["signature_base"].encode())).decode()
        + ":",
    )

    assert _send_vector_request(resigned, []).content == case["response"]["body"].encode()


@pytest.mark.parametrize("context", [b"", b"tamga/license-file/v1", b"tamga/offline-proof/v3"])
def test_a_signature_base_signed_under_another_context_is_refused(context: bytes) -> None:
    case = CASES["valid_validate_key_with_body"]
    signature = PRIVATE.sign(case["signature_base"].encode(), context=context)
    mutated = _with_signed(case, signature="sig1=:" + base64.b64encode(signature).decode() + ":")

    with pytest.raises(ResponseSignatureInvalidError) as caught:
        _send_vector_request(mutated, [])

    assert "(signature)" in caught.value.detail


def test_error_responses_are_not_verified_and_surface_their_own_error() -> None:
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
    assert all(n.startswith('algorithm="ml-dsa-87"; nonce="') for n in nonces)


def test_no_identity_encoding_is_forced_and_the_request_body_is_never_compressed() -> None:
    seen: list[httpx.Request] = []
    _send_vector_request(CASES["valid_validate_key_with_body"], seen)

    assert seen[0].headers.get("Accept-Encoding") != "identity"
    assert "Content-Encoding" not in seen[0].headers


def test_a_compressed_signed_reply_is_decompressed_and_verified() -> None:
    # The signature travels in the body, so transport compression is allowed.
    case = CASES["valid_validate_key_with_body"]

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            content=gzip.compress(case["response"]["envelope"].encode()),
            headers={"Content-Encoding": "gzip", "Content-Type": "application/vnd.api+json"},
        )

    cfg = _config(case)
    client = TamgaClient(cfg, transport=httpx.MockTransport(handler))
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

    assert response.content == case["response"]["body"].encode()
    assert "Content-Encoding" not in response.headers


def test_a_retried_request_resends_the_same_bytes_with_a_fresh_nonce() -> None:
    case = CASES["valid_validate_key_with_body"]
    seen: list[httpx.Request] = []
    nonces = iter(["N" * 32, _nonce_of(case)])

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if len(seen) == 1:
            return httpx.Response(429, headers={"Retry-After": "0"}, json={"errors": []})
        return httpx.Response(200, content=case["response"]["envelope"].encode())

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


def test_a_signed_inner_body_with_a_duplicated_key_is_refused() -> None:
    """A duplicated `meta` inside the body could make `ts` and the verdict disagree."""
    case = CASES["valid_validate_key_with_body"]
    inner = case["response"]["body"].replace('"meta":', '"meta":{"ts":"x"},"meta":', 1).encode()
    digest = request_digest(inner)
    lines = case["signature_base"].split("\n")
    lines[1] = f'"content-digest": {digest}'
    base = "\n".join(lines)
    mutated = _with_signed(
        case,
        body=base64.b64encode(inner).decode(),
        content_digest=digest,
        signature="sig1=:" + base64.b64encode(PRIVATE.sign_response(base.encode())).decode() + ":",
    )

    with pytest.raises(ResponseSignatureInvalidError) as caught:
        _send_vector_request(mutated, [])

    assert "no timestamp" in caught.value.detail
