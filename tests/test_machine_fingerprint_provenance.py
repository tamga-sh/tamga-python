"""The server's fingerprint provenance (``tamga-api`` 0.5.2): four read-only machine
attributes, the policy minimum and the list filter.

Every shape is what the server's serializers emit (``machines/serializer.rs``,
``policies/serializer.rs``, ``list_machines.rs``), plus the two shapes an SDK has to keep
decoding: a response from a server that predates the attributes, and a strength level it does
not know yet. Signed ``.mach`` files here are built with this repo's own test signer; the
server-minted fixtures stay untouched.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any
from uuid import UUID

import httpx
import pytest

from tamga.checkout.machine_file import MachineFile
from tamga.client import TamgaClient
from tamga.models.machine import FingerprintStrength
from tamga.models.policy import LicenseScheme, PolicyResource
from tests.test_machine_checkout import _make_plain_certificate, _public_key_bytes
from tests.test_machine_file_full_attributes import FINGERPRINT, NOW, full_payload
from tests.test_machine_read import ACCOUNT_PATH, LICENSE_ID, MACHINE_ID, _machine_data, _page_meta
from tests.test_policy_read import POLICY_ID, _policy_data

Make = Callable[[Callable[[httpx.Request], httpx.Response]], TamgaClient]

WIRE_LEVELS = [
    ("HARDWARE", FingerprintStrength.HARDWARE),
    ("HARDWARE_WEAK", FingerprintStrength.HARDWARE_WEAK),
    ("OS_INSTALL", FingerprintStrength.OS_INSTALL),
    ("CUSTOM", FingerprintStrength.CUSTOM),
    ("UNREPORTED", FingerprintStrength.UNREPORTED),
]


def _get_machine(make_client: Make, **attributes: object) -> Any:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"data": _machine_data(**attributes)})

    return make_client(handler).machines.get(MACHINE_ID)


def _get_policy(make_client: Make, **attributes: object) -> PolicyResource:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"data": _policy_data(**attributes)})

    return make_client(handler).policies.get(POLICY_ID)


# ── machine attributes ────────────────────────────────────────────────────────


@pytest.mark.parametrize(("wire", "expected"), WIRE_LEVELS)
def test_a_machine_decodes_each_of_the_five_strength_levels(
    make_client: Make, wire: str, expected: FingerprintStrength
) -> None:
    machine = _get_machine(make_client, fingerprint_strength=wire)

    assert machine.fingerprint_strength is expected
    assert machine.fingerprint_strength.value == wire
    assert machine.fingerprint_strength.is_known


def test_a_machine_carries_all_four_provenance_attributes(make_client: Make) -> None:
    machine = _get_machine(
        make_client,
        fingerprint_scheme="tamga-hw-v1",
        fingerprint_source="permanent-mac",
        fingerprint_strength="HARDWARE_WEAK",
        fingerprint_below_minimum=True,
    )

    assert machine.fingerprint_scheme == "tamga-hw-v1"
    assert machine.fingerprint_source == "permanent-mac"
    assert machine.fingerprint_strength is FingerprintStrength.HARDWARE_WEAK
    assert machine.fingerprint_below_minimum is True


def test_a_response_from_an_older_server_still_decodes(make_client: Make) -> None:
    machine = _get_machine(make_client)

    assert machine.fingerprint_scheme is None
    assert machine.fingerprint_source is None
    assert machine.fingerprint_strength is FingerprintStrength.UNREPORTED
    assert machine.fingerprint_below_minimum is False


def test_null_provenance_attributes_read_as_unreported(make_client: Make) -> None:
    machine = _get_machine(
        make_client,
        fingerprint_scheme=None,
        fingerprint_source=None,
        fingerprint_strength=None,
        fingerprint_below_minimum=False,
    )

    assert machine.fingerprint_strength is FingerprintStrength.UNREPORTED
    assert machine.fingerprint_scheme is None


def test_an_unknown_strength_keeps_its_string_and_does_not_break_the_machine(
    make_client: Make,
) -> None:
    machine = _get_machine(make_client, fingerprint_strength="TPM_ATTESTED", name="kept")

    assert machine.fingerprint_strength.value == "TPM_ATTESTED"
    assert machine.fingerprint_strength == "TPM_ATTESTED"
    assert not machine.fingerprint_strength.is_known
    assert machine.fingerprint_strength not in set(FingerprintStrength)
    assert machine.name == "kept"
    assert machine.fingerprint == "fp-abc"


def test_unknown_strength_levels_are_distinct_from_each_other_and_from_known_ones() -> None:
    a = FingerprintStrength("NEW_A")
    b = FingerprintStrength("NEW_B")

    assert a != b
    assert a != FingerprintStrength.HARDWARE
    assert FingerprintStrength("NEW_A") == a


def test_a_listed_machine_with_an_unknown_level_does_not_fail_the_page(make_client: Make) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "data": [
                    _machine_data(fingerprint_strength="HARDWARE"),
                    _machine_data(fingerprint_strength="FUTURE_LEVEL"),
                ],
                "meta": _page_meta(1, 2),
            },
        )

    page = make_client(handler).machines.list()

    assert [m.fingerprint_strength.value for m in page.items] == ["HARDWARE", "FUTURE_LEVEL"]


def test_a_non_string_strength_is_refused_not_coerced(make_client: Make) -> None:
    with pytest.raises(ValueError, match="FingerprintStrength"):
        _get_machine(make_client, fingerprint_strength=3)


# ── signed .mach files ────────────────────────────────────────────────────────


def _verify(ed25519_keypair: Any, payload: dict[str, Any]) -> Any:
    private_key, public_key = ed25519_keypair
    scheme = LicenseScheme.ED25519_SIGN
    certificate = _make_plain_certificate(scheme, private_key, payload)
    return MachineFile.parse(certificate).verify(
        _public_key_bytes(scheme, public_key), scheme, fingerprint=FINGERPRINT, now=NOW
    )


def test_a_signed_machine_file_with_the_attributes_exposes_them(ed25519_keypair: Any) -> None:
    payload = full_payload(
        fingerprint_scheme="tamga-hw-v1",
        fingerprint_source="boot-disk-serial",
        fingerprint_strength="HARDWARE",
        fingerprint_below_minimum=False,
    )

    machine = _verify(ed25519_keypair, payload)

    assert machine.fingerprint_scheme == "tamga-hw-v1"
    assert machine.fingerprint_source == "boot-disk-serial"
    assert machine.fingerprint_strength is FingerprintStrength.HARDWARE
    assert machine.fingerprint_below_minimum is False
    # The signature covered these exact bytes: they come back untouched in the raw payload.
    assert machine.raw["data"]["attributes"]["fingerprint_strength"] == "HARDWARE"


def test_a_signed_machine_file_flags_a_machine_below_the_minimum(ed25519_keypair: Any) -> None:
    machine = _verify(
        ed25519_keypair,
        full_payload(fingerprint_strength="OS_INSTALL", fingerprint_below_minimum=True),
    )

    assert machine.fingerprint_strength is FingerprintStrength.OS_INSTALL
    assert machine.fingerprint_below_minimum is True


def test_a_signed_machine_file_issued_before_the_attributes_still_verifies(
    ed25519_keypair: Any,
) -> None:
    machine = _verify(ed25519_keypair, full_payload())

    assert machine.fingerprint_scheme is None
    assert machine.fingerprint_source is None
    assert machine.fingerprint_strength is FingerprintStrength.UNREPORTED
    assert machine.fingerprint_below_minimum is False
    assert "fingerprint_strength" not in machine.raw["data"]["attributes"]


def test_a_signed_machine_file_with_an_unknown_level_still_verifies(ed25519_keypair: Any) -> None:
    machine = _verify(ed25519_keypair, full_payload(fingerprint_strength="FUTURE_LEVEL"))

    assert machine.fingerprint_strength.value == "FUTURE_LEVEL"
    assert machine.license_id == UUID(full_payload()["data"]["attributes"]["license_id"])


def test_a_signed_machine_file_with_a_non_string_strength_is_a_payload_error(
    ed25519_keypair: Any,
) -> None:
    with pytest.raises(ValueError, match="fingerprint_strength"):
        _verify(ed25519_keypair, full_payload(fingerprint_strength=7))


# ── policy minimum ────────────────────────────────────────────────────────────


def test_a_policy_without_a_minimum_reads_none(make_client: Make) -> None:
    assert _get_policy(make_client).fingerprint_min_strength is None


def test_a_policy_with_a_null_minimum_reads_none(make_client: Make) -> None:
    assert _get_policy(make_client, fingerprint_min_strength=None).fingerprint_min_strength is None


@pytest.mark.parametrize("wire", ["HARDWARE", "HARDWARE_WEAK", "OS_INSTALL"])
def test_a_policy_minimum_decodes_each_level_the_server_stores(
    make_client: Make, wire: str
) -> None:
    policy = _get_policy(make_client, fingerprint_min_strength=wire)

    assert policy.fingerprint_min_strength is FingerprintStrength(wire)


def test_a_policy_with_an_unknown_minimum_keeps_the_string_and_still_decodes(
    make_client: Make,
) -> None:
    policy = _get_policy(make_client, fingerprint_min_strength="TPM_ATTESTED", max_machines=9)

    assert policy.fingerprint_min_strength is not None
    assert policy.fingerprint_min_strength.value == "TPM_ATTESTED"
    assert not policy.fingerprint_min_strength.is_known
    assert policy.max_machines == 9


def test_a_policy_built_by_hand_defaults_to_no_minimum() -> None:
    policy = PolicyResource.from_api(_policy_data()["attributes"])

    assert policy.fingerprint_min_strength is None


# ── list filter ───────────────────────────────────────────────────────────────


def test_the_strength_filter_is_one_comma_separated_parameter(make_client: Make) -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"data": [], "meta": _page_meta(1, 0)})

    make_client(handler).machines.list(
        license_id=LICENSE_ID,
        fingerprint_strengths=[
            FingerprintStrength.HARDWARE_WEAK,
            FingerprintStrength.OS_INSTALL,
            "CUSTOM",
        ],
    )

    (request,) = seen
    assert request.url.path == f"{ACCOUNT_PATH}/machines"
    assert request.url.params.get_list("filter[fingerprint_strength]") == [
        "HARDWARE_WEAK,OS_INSTALL,CUSTOM"
    ]
    assert request.url.params["filter[license]"] == str(LICENSE_ID)


def test_a_single_strength_is_sent_without_a_separator(make_client: Make) -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"data": [], "meta": _page_meta(1, 0)})

    make_client(handler).machines.list(fingerprint_strengths=[FingerprintStrength.UNREPORTED])

    assert seen[0].url.params["filter[fingerprint_strength]"] == "UNREPORTED"


@pytest.mark.parametrize("empty", [None, [], ()])
def test_an_empty_strength_filter_sends_no_parameter(make_client: Make, empty: Any) -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"data": [], "meta": _page_meta(1, 0)})

    make_client(handler).machines.list(fingerprint_strengths=empty)

    assert "filter[fingerprint_strength]" not in seen[0].url.params


@pytest.mark.parametrize("bad", ["", "A,B"])
def test_a_strength_that_would_corrupt_the_csv_is_refused_before_any_request(
    make_client: Make, bad: str
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("no request must be made")

    with pytest.raises(ValueError, match="fingerprint strength"):
        make_client(handler).machines.list(fingerprint_strengths=[bad])


def test_a_lone_strength_instead_of_a_sequence_is_refused(make_client: Make) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("no request must be made")

    with pytest.raises(TypeError, match="sequence"):
        make_client(handler).machines.list(
            fingerprint_strengths=FingerprintStrength.HARDWARE  # type: ignore[arg-type]
        )
