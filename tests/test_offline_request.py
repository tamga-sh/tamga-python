"""The activation request (``tor1``): byte layout against the server vectors, and validation."""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

import pytest

from tamga.offline.errors import InvalidOfflineRequest, OfflineRequestTooLarge
from tamga.offline.request import (
    MAX_REQUEST_BYTES,
    REQUEST_PREFIX,
    MachineInfo,
    RequestFields,
    RequestKind,
    encode_request,
    new_nonce,
    request_digest,
    request_file_name,
    wrap_request,
)
from tests.offline_support import load_vectors

VECTORS = load_vectors("offline-request-v1.json")
VALID = [c for c in VECTORS["cases"] if c["expect"] == "ok"]
EXACT = [c for c in VALID if c["build_exact"]]
ACCOUNT = "01936f3e-0000-7000-8000-00000000a001"
PRODUCT = "01936f3e-0000-7000-8000-00000000d001"
NONCE = "lYP3uVvmU9al0yT9aa_yUaYwokQp-qQKaDE1QcxuiWA"


def fields_from(inputs: dict[str, Any]) -> RequestFields:
    """A builder input from a vector's ``inputs`` (the wire JSON), nonce and iat injected."""
    meta = inputs["fingerprint_meta"]
    return RequestFields(
        kind=RequestKind(inputs["kind"]),
        account_id=inputs["account_id"],
        product_id=inputs["product_id"],
        license_id=inputs["license_id"],
        machine_id=inputs["machine_id"],
        fingerprint=inputs["fingerprint"],
        scheme=meta["scheme"],
        source=meta.get("source"),
        machine=MachineInfo(**inputs["machine"]),
        nonce=inputs["nonce"],
        iat=inputs["iat"],
        sdk=inputs["sdk"],
    )


def base_fields(**changes: Any) -> RequestFields:
    values: dict[str, Any] = {
        "kind": RequestKind.ACTIVATE,
        "account_id": ACCOUNT,
        "product_id": PRODUCT,
        "license_id": None,
        "machine_id": None,
        "fingerprint": "fp-1",
        "scheme": "custom",
        "source": None,
        "machine": MachineInfo(),
        "nonce": NONCE,
        "iat": 1796000000,
        "sdk": "tamga-python/1.0.0",
    }
    values.update(changes)
    return RequestFields(**values)


def decode(text: str) -> dict[str, Any]:
    body = text[len(REQUEST_PREFIX) :]
    loaded = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    assert isinstance(loaded, dict)
    return loaded


def test_the_vector_file_is_not_empty() -> None:
    assert len(VALID) >= 13
    assert len(EXACT) >= 9
    assert {c["inputs"]["kind"] for c in VALID} == {"activate", "renew", "deactivate"}


@pytest.mark.parametrize("case", EXACT, ids=[c["name"] for c in EXACT])
def test_a_request_built_from_the_vector_inputs_is_byte_equal_to_the_vector_text(
    case: dict[str, Any],
) -> None:
    request = encode_request(fields_from(case["inputs"]), None)

    assert request.text == case["text"]
    assert request.digest == case["digest"]
    assert request_digest(request.text) == case["digest"]


@pytest.mark.parametrize(
    "case",
    [c for c in VALID if not c["build_exact"] and "decoded" not in c],
    ids=lambda c: c["name"],
)
def test_a_request_that_is_not_byte_exact_still_decodes_to_the_vector_inputs(
    case: dict[str, Any],
) -> None:
    request = encode_request(fields_from(case["inputs"]), None)

    assert decode(request.text) == case["inputs"]
    assert request.text.startswith(REQUEST_PREFIX)
    assert len(request.text.encode()) <= MAX_REQUEST_BYTES


def test_a_request_with_an_upper_case_uuid_is_refused_on_the_build_side() -> None:
    case = next(c for c in VALID if c["name"] == "valid_upper_case_uuid")

    with pytest.raises(InvalidOfflineRequest):
        encode_request(fields_from(case["inputs"]), None)
    assert encode_request(fields_from(case["decoded"]), None).text.startswith(REQUEST_PREFIX)


def test_members_are_in_contract_order_and_unset_ones_are_omitted() -> None:
    request = encode_request(base_fields(machine=MachineInfo(hostname="h", cores=8)), None)

    payload = decode(request.text)
    assert list(payload) == [
        "v",
        "kind",
        "account_id",
        "product_id",
        "license_id",
        "machine_id",
        "fingerprint",
        "fingerprint_meta",
        "machine",
        "nonce",
        "iat",
        "sdk",
    ]
    assert payload["license_id"] is None
    assert payload["machine_id"] is None
    assert payload["machine"] == {"hostname": "h", "cores": 8}
    assert payload["fingerprint_meta"] == {"scheme": "custom"}
    assert b"null" in base64.urlsafe_b64decode(request.text[5:] + "==")


def test_the_digest_file_name_and_file_bytes_follow_the_contract() -> None:
    request = encode_request(base_fields(fingerprint="fp-1"), None)

    assert request.digest == hashlib.sha256(request.text.encode("ascii")).hexdigest()
    assert request.file_name == f"tamga-activate-{hashlib.sha256(b'fp-1').hexdigest()[:8]}.req"
    assert request.file_bytes == request.text.encode("ascii") + b"\n"
    assert request.url is None
    assert request.nonce == NONCE
    assert request.kind is RequestKind.ACTIVATE


def test_the_page_url_carries_the_request_in_the_fragment() -> None:
    request = encode_request(base_fields(), "https://console.example.com/")

    assert request.url == f"https://console.example.com/{ACCOUNT}/activate#r={request.text}"


def test_wrapping_a_stored_text_gives_the_same_companions() -> None:
    built = encode_request(base_fields(), "https://c.example")

    again = wrap_request(
        RequestKind.ACTIVATE, built.text, NONCE, ACCOUNT, "fp-1", "https://c.example"
    )

    assert again == built


def test_the_file_name_uses_the_first_four_bytes_of_the_fingerprint_hash() -> None:
    assert request_file_name(RequestKind.RENEW, "fp-1").startswith("tamga-renew-")
    assert request_file_name(RequestKind.DEACTIVATE, "x").startswith("tamga-deactivate-")


def test_a_nonce_is_32_random_bytes_in_base64url_without_padding() -> None:
    first, second = new_nonce(), new_nonce()

    assert first != second
    assert len(first) == 43
    assert "=" not in first
    assert len(base64.urlsafe_b64decode(first + "=")) == 32


def test_the_text_is_ascii_even_when_a_member_is_not() -> None:
    request = encode_request(base_fields(machine=MachineInfo(name="Büro ☃")), None)

    assert request.text.isascii()
    assert decode(request.text)["machine"]["name"] == "Büro ☃"


def test_an_oversized_request_is_refused() -> None:
    big = MachineInfo(name="n" * 255, hostname="h" * 255, platform="p" * 255)

    with pytest.raises(OfflineRequestTooLarge, match="1536") as caught:
        encode_request(base_fields(machine=big, fingerprint="f" * 255), None)

    # A47: a local size failure has its own SDK-only name, not the server's wire code.
    assert caught.value.code == "OFFLINE_REQUEST_TOO_LARGE"
    assert isinstance(caught.value, InvalidOfflineRequest)


def test_a_local_field_failure_never_carries_the_servers_wire_code() -> None:
    # A47: OFFLINE_REQUEST_INVALID is the server's 400; a request this SDK refuses to build
    # never reached the server, so it reports the SDK-local OFFLINE_CONFIG_INVALID instead.
    with pytest.raises(InvalidOfflineRequest) as caught:
        encode_request(base_fields(fingerprint="has\x00nul"), None)

    assert caught.value.code == "OFFLINE_CONFIG_INVALID"
    assert caught.value.code != "OFFLINE_REQUEST_INVALID"
    assert not isinstance(caught.value, OfflineRequestTooLarge)


@pytest.mark.parametrize(
    "changes",
    [
        {"fingerprint": ""},
        {"fingerprint": "f" * 256},
        {"fingerprint": "é" * 128},
        {"fingerprint": "a\x00b"},
        {"fingerprint": "a\ud800b"},
        {"fingerprint": 5},
        {"sdk": "tamga"},
        {"sdk": "/1.0.0"},
        {"sdk": "tamga/"},
        {"sdk": " /1.0.0"},
        {"sdk": "tamga/  "},
        {"sdk": "tamga/﻿1.0.0"},
        {"sdk": "s/" + "v" * 63},
        {"scheme": ""},
        {"scheme": "tamga​"},
        {"scheme": "s" * 65},
        {"source": ""},
        {"source": "x‮"},
        {"nonce": "A" * 42},
        {"nonce": "A" * 44},
        {"nonce": "A" * 42 + "B"},
        {"nonce": "A" * 42 + "="},
        {"nonce": "+" * 43},
        {"account_id": "01936F3E-0000-7000-8000-00000000A001"},
        {"account_id": "{" + ACCOUNT + "}"},
        {"product_id": ACCOUNT.replace("-", "")},
        {"license_id": "urn:uuid:" + ACCOUNT},
        {"iat": "1796000000"},
        {"iat": -1},
        {"iat": True},
        {"kind": RequestKind.ACTIVATE, "machine_id": ACCOUNT},
        {"kind": RequestKind.RENEW, "machine_id": None, "license_id": ACCOUNT},
        {"kind": RequestKind.RENEW, "machine_id": ACCOUNT, "license_id": None},
        {"kind": RequestKind.DEACTIVATE, "machine_id": None, "license_id": ACCOUNT},
    ],
    ids=lambda c: ",".join(f"{k}={str(v)[:12]!r}" for k, v in c.items()),
)
def test_the_builder_refuses_what_the_server_would(changes: dict[str, Any]) -> None:
    with pytest.raises(InvalidOfflineRequest):
        encode_request(base_fields(**changes), None)


@pytest.mark.parametrize(
    "machine",
    [
        MachineInfo(name=""),
        MachineInfo(name="x" * 256),
        MachineInfo(name="   "),
        MachineInfo(name=" "),
        MachineInfo(name="　 "),
        MachineInfo(hostname="lab\x07"),
        MachineInfo(hostname="lab\nrack"),
        MachineInfo(hostname="a\x7fb"),
        MachineInfo(hostname="a\x85b"),
        MachineInfo(platform="a b"),
        MachineInfo(platform="a b"),
        MachineInfo(platform="a­b"),
        MachineInfo(platform="linux‮"),
        MachineInfo(name="lab​1"),
        MachineInfo(name="a﻿b"),
        MachineInfo(name="a\U000e0001b"),
        MachineInfo(cores=-1),
        MachineInfo(cores=2**31),
        MachineInfo(memory=-1),
        MachineInfo(memory=2**63),
        MachineInfo(disk=-1),
        MachineInfo(disk=2**63),
        MachineInfo(cores=True),
        MachineInfo(memory=1.5),  # type: ignore[arg-type]
        MachineInfo(name=5),  # type: ignore[arg-type]
    ],
    ids=lambda m: repr(m)[:60],
)
def test_the_builder_refuses_a_machine_member_the_server_would(machine: MachineInfo) -> None:
    with pytest.raises(InvalidOfflineRequest):
        encode_request(base_fields(machine=machine), None)


def test_machine_numbers_at_the_limits_are_accepted() -> None:
    machine = MachineInfo(cores=2**31 - 1, memory=2**63 - 1, disk=0)

    assert decode(encode_request(base_fields(machine=machine), None).text)["machine"] == {
        "cores": 2**31 - 1,
        "memory": 2**63 - 1,
        "disk": 0,
    }


def test_the_fingerprint_may_hold_control_and_format_characters_as_online_does() -> None:
    encode_request(base_fields(fingerprint="fp \t​‮ é"), None)


def test_errors_never_repeat_the_offending_value() -> None:
    with pytest.raises(InvalidOfflineRequest) as caught:
        encode_request(base_fields(fingerprint="SECRET-VALUE\x00"), None)

    assert "SECRET-VALUE" not in str(caught.value)


INVALID_BUILD_SIDE = {
    "empty_fingerprint",
    "fingerprint_256_bytes",
    "fingerprint_256_bytes_of_two_byte_characters",
    "fingerprint_contains_nul",
    "sdk_65_bytes",
    "sdk_without_version",
    "sdk_with_empty_name",
    "sdk_with_empty_version",
    "sdk_with_blank_name",
    "sdk_with_blank_version",
    "sdk_with_byte_order_mark",
    "machine_name_control_character",
    "machine_name_newline",
    "machine_hostname_zero_width_space",
    "machine_platform_bidi_override",
    "machine_name_line_separator",
    "machine_name_paragraph_separator",
    "machine_name_soft_hyphen",
    "machine_name_whitespace_only",
    "machine_name_no_break_space_only",
    "fingerprint_meta_scheme_zero_width",
    "nonce_31_bytes",
    "nonce_33_bytes",
    "nonce_padded",
    "nonce_non_zero_trailing_bits",
    "machine_cores_2_pow_31",
    "machine_memory_2_pow_63",
    "machine_cores_negative",
    "account_id_braced",
    "account_id_without_hyphens",
    "account_id_urn",
    "activate_with_machine_id",
    "renew_without_machine_id",
    "renew_without_license_id",
    "over_size",
    "over_size_by_one_byte",
}


@pytest.mark.parametrize("name", sorted(INVALID_BUILD_SIDE))
def test_every_invalid_vector_that_a_builder_can_express_is_refused(name: str) -> None:
    case = next(c for c in VECTORS["cases"] if c["name"] == name)
    assert case["expect"] == "OFFLINE_REQUEST_INVALID"
    payload = decode(case["text"])

    with pytest.raises(InvalidOfflineRequest) as caught:
        encode_request(fields_from(payload), None)

    expected = (
        "OFFLINE_REQUEST_TOO_LARGE" if name.startswith("over_size") else "OFFLINE_CONFIG_INVALID"
    )
    assert caught.value.code == expected
