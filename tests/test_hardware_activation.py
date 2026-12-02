"""Activation writes ``metadata.fingerprint`` and refuses a caller's use of that key."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any
from uuid import UUID

import httpx
import pytest

from tamga.client import TamgaClient
from tamga.fingerprint import (
    HardwareFingerprint,
    ReservedMetadataKeyError,
    Source,
    Strength,
    activation_metadata,
)

ACCOUNT_PATH = "/v1/accounts/018f2f3a-0000-7000-8000-000000000001"
LICENSE_ID = UUID("018f2f3a-0000-7000-8000-000000000050")
MACHINE_ID = UUID("018f2f3a-0000-7000-8000-000000000051")
HEX = "ab" * 32

DETECTED = HardwareFingerprint(
    value=HEX, source=Source.BOOT_DISK_SERIAL, strength=Strength.HARDWARE
)


def _machine(fingerprint: str) -> dict[str, Any]:
    return {
        "id": str(MACHINE_ID),
        "type": "machines",
        "attributes": {"fingerprint": fingerprint, "heartbeat_status": "NOT_STARTED"},
    }


def _recording_client(
    make_client: Callable[[Callable[[httpx.Request], httpx.Response]], TamgaClient],
    bodies: list[dict[str, Any]],
    *,
    taken: bool = False,
) -> TamgaClient:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == f"{ACCOUNT_PATH}/machines" and request.method == "POST":
            bodies.append(json.loads(request.content))
            if taken:
                return httpx.Response(
                    409,
                    json={
                        "errors": [
                            {
                                "id": "e1",
                                "status": "409",
                                "code": "FINGERPRINT_TAKEN",
                                "title": "Conflict",
                                "detail": "taken",
                            }
                        ]
                    },
                )
            return httpx.Response(
                201, json={"data": _machine(bodies[-1]["data"]["attributes"]["fingerprint"])}
            )
        if "actions/validate" in request.url.path:
            return httpx.Response(
                200,
                json={
                    "data": _machine(HEX),
                    "meta": {
                        "ts": "2024-01-01T00:00:00Z",
                        "valid": True,
                        "detail": "is valid",
                        "code": "VALID",
                    },
                },
            )
        if request.method == "GET" and request.url.path.endswith("/machines"):
            return httpx.Response(
                200,
                json={
                    "data": [_machine(HEX)],
                    "meta": {"page": {"number": 1, "size": 100, "total": 1, "totalPages": 1}},
                },
            )
        raise AssertionError(f"unexpected request: {request.method} {request.url}")

    return make_client(handler)


def test_detected_fingerprint_sends_value_and_metadata(
    make_client: Callable[[Callable[[httpx.Request], httpx.Response]], TamgaClient],
) -> None:
    bodies: list[dict[str, Any]] = []
    client = _recording_client(make_client, bodies)

    machine = client.machines.activate_machine(LICENSE_ID, DETECTED, name="laptop")

    attributes = bodies[0]["data"]["attributes"]
    assert attributes["fingerprint"] == HEX
    assert attributes["name"] == "laptop"
    assert attributes["metadata"] == {
        "fingerprint": {
            "scheme": "tamga-hw-v1",
            "source": "boot-disk-serial",
            "strength": "hardware",
        }
    }
    assert machine.fingerprint == HEX


def test_custom_string_fingerprint_records_scheme_custom(
    make_client: Callable[[Callable[[httpx.Request], httpx.Response]], TamgaClient],
) -> None:
    bodies: list[dict[str, Any]] = []
    client = _recording_client(make_client, bodies)

    client.machines.activate_machine(LICENSE_ID, "custom-fp")

    attributes = bodies[0]["data"]["attributes"]
    assert attributes["fingerprint"] == "custom-fp"
    assert attributes["metadata"] == {"fingerprint": {"scheme": "custom"}}


def test_callers_other_metadata_keys_pass_through_unchanged(
    make_client: Callable[[Callable[[httpx.Request], httpx.Response]], TamgaClient],
) -> None:
    bodies: list[dict[str, Any]] = []
    client = _recording_client(make_client, bodies)
    mine = {"team": "blue", "nested": {"a": 1}}

    client.machines.activate_machine(LICENSE_ID, DETECTED, metadata=mine)

    sent = bodies[0]["data"]["attributes"]["metadata"]
    assert sent["team"] == "blue"
    assert sent["nested"] == {"a": 1}
    assert set(sent) == {"team", "nested", "fingerprint"}
    assert mine == {"team": "blue", "nested": {"a": 1}}, "the caller's dict is not modified"


@pytest.mark.parametrize("fingerprint", ["custom-fp", DETECTED])
def test_reserved_key_in_callers_metadata_is_refused_before_any_request(
    make_client: Callable[[Callable[[httpx.Request], httpx.Response]], TamgaClient],
    fingerprint: str | HardwareFingerprint,
) -> None:
    bodies: list[dict[str, Any]] = []
    client = _recording_client(make_client, bodies)

    with pytest.raises(ReservedMetadataKeyError) as excinfo:
        client.machines.activate_machine(
            LICENSE_ID, fingerprint, metadata={"fingerprint": "mine", "other": 1}
        )

    assert isinstance(excinfo.value, ValueError)
    assert bodies == [], "nothing may reach the server"


def test_idempotent_activation_recovers_a_taken_detected_fingerprint(
    make_client: Callable[[Callable[[httpx.Request], httpx.Response]], TamgaClient],
) -> None:
    bodies: list[dict[str, Any]] = []
    client = _recording_client(make_client, bodies, taken=True)

    machine = client.machines.activate_machine_idempotent(LICENSE_ID, DETECTED)

    assert machine.id == MACHINE_ID
    assert machine.fingerprint == HEX


def test_activation_metadata_helper_is_pure() -> None:
    mine = {"k": 1}
    first = activation_metadata(DETECTED, mine)
    second = activation_metadata(DETECTED, mine)
    assert first == second
    assert first is not second
    assert mine == {"k": 1}
    assert activation_metadata("x") == {"fingerprint": {"scheme": "custom"}}
    assert activation_metadata("x", None) == {"fingerprint": {"scheme": "custom"}}
