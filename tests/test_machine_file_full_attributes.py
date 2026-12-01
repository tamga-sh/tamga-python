"""Fully formed machine files (the real attribute set), made with this repo's own test signer.

These mirror the attribute set the server serialises into a machine file — ``license_id``,
``policy_id``, ``owner_id``/``group_id``/``environment_id`` (uuid or null), ``fingerprint``,
``cores``/``memory``/``disk``, ``ip``/``hostname``/``platform``/``name``, ``heartbeat_status``,
the four timestamps, ``metadata`` — and cover all four signing schemes, plain and encrypted.

They prove **post-authentication** behaviour (ids, fields, the raw payload round trip), not the
wire format: the server-minted fixtures under ``tests/fixtures/machine_files/`` remain the only
evidence for that, and they are legacy (no ids).

TODO: swap in server-regenerated fixtures when the API team supplies them.
"""

from __future__ import annotations

import json
from typing import Any
from uuid import UUID

import pytest

from tamga.checkout.machine_file import MachineFile
from tamga.models.machine import HeartbeatStatus
from tamga.models.policy import LicenseScheme
from tests.test_machine_checkout import (
    _make_encrypted_certificate,
    _make_plain_certificate,
    _public_key_bytes,
)

LICENSE_ID = "018f2f3a-0000-7000-8000-0000000000b1"
POLICY_ID = "018f2f3a-0000-7000-8000-0000000000c1"
OWNER_ID = "018f2f3a-0000-7000-8000-0000000000f1"
GROUP_ID = "018f2f3a-0000-7000-8000-0000000000f2"
ENVIRONMENT_ID = "018f2f3a-0000-7000-8000-0000000000f3"
MACHINE_ID = "018f2f3a-0000-7000-8000-0000000000e1"
FINGERPRINT = "fp-full-0001"
LICENSE_KEY = "TEST-LICENSE-KEY-0000-1111-2222-3333"
NOW = 1_800_000_000
CLAIMS = {"iat": NOW - 10, "exp": NOW + 3600, "jti": "jti-full", "kid": "kid-full"}

SCHEMES = [
    pytest.param(LicenseScheme.ED25519_SIGN, "ed25519_keypair", id="ed25519"),
    pytest.param(LicenseScheme.RSA_2048_PKCS1_SIGN, "rsa_keypair", id="rsa_pkcs1"),
    pytest.param(LicenseScheme.RSA_2048_PKCS1_PSS_SIGN, "rsa_keypair", id="rsa_pss"),
    pytest.param(LicenseScheme.ECDSA_P256_SIGN, "ecdsa_keypair", id="ecdsa_p256"),
]


def full_payload(**attribute_changes: Any) -> dict[str, Any]:
    attributes: dict[str, Any] = {
        "license_id": LICENSE_ID,
        "policy_id": POLICY_ID,
        "owner_id": OWNER_ID,
        "group_id": GROUP_ID,
        "environment_id": ENVIRONMENT_ID,
        "fingerprint": FINGERPRINT,
        "cores": 8,
        "memory": 16384,
        "disk": 512000,
        "ip": "203.0.113.10",
        "hostname": "full-host",
        "platform": "linux",
        "name": "full machine",
        "heartbeat_status": "ALIVE",
        "last_heartbeat_at": "2026-11-30T10:00:00.000000Z",
        "next_heartbeat_at": "2026-11-30T10:10:00.000000Z",
        "last_check_out_at": "2026-11-30T09:00:00.000000Z",
        "metadata": {"tier": "gold"},
        "created": "2026-11-01T00:00:00.000000Z",
        "updated": "2026-11-30T09:00:00.000000Z",
    }
    attributes.update(attribute_changes)
    return {
        "data": {"id": MACHINE_ID, "type": "machines", "attributes": attributes},
        "meta": CLAIMS,
    }


@pytest.mark.parametrize(("scheme", "keypair"), SCHEMES)
@pytest.mark.parametrize("encrypted", [False, True], ids=["plain", "encrypted"])
def test_a_fully_formed_machine_file_verifies_and_exposes_every_field(
    request: pytest.FixtureRequest, scheme: LicenseScheme, keypair: str, encrypted: bool
) -> None:
    private_key, public_key = request.getfixturevalue(keypair)
    payload = full_payload()
    certificate = (
        _make_encrypted_certificate(scheme, private_key, payload, LICENSE_KEY, FINGERPRINT)
        if encrypted
        else _make_plain_certificate(scheme, private_key, payload)
    )

    machine = MachineFile.parse(certificate).verify(
        _public_key_bytes(scheme, public_key),
        scheme,
        license_key=LICENSE_KEY if encrypted else None,
        fingerprint=FINGERPRINT,
        now=NOW,
    )

    assert machine.license_id == UUID(LICENSE_ID)
    assert machine.policy_id == UUID(POLICY_ID)
    assert machine.owner_id == UUID(OWNER_ID)
    assert machine.group_id == UUID(GROUP_ID)
    assert machine.environment_id == UUID(ENVIRONMENT_ID)
    assert machine.fingerprint == FINGERPRINT
    assert (machine.cores, machine.memory, machine.disk) == (8, 16384, 512000)
    assert (machine.ip, machine.hostname, machine.platform, machine.name) == (
        "203.0.113.10",
        "full-host",
        "linux",
        "full machine",
    )
    assert machine.heartbeat_status is HeartbeatStatus.ALIVE
    assert machine.metadata == {"tier": "gold"}
    assert machine.raw == json.loads(json.dumps(payload))  # the whole signed payload round-trips


@pytest.mark.parametrize(("scheme", "keypair"), SCHEMES)
@pytest.mark.parametrize("missing", ["license_id", "policy_id"])
def test_a_machine_file_missing_a_signed_id_is_refused_under_every_scheme(
    request: pytest.FixtureRequest, scheme: LicenseScheme, keypair: str, missing: str
) -> None:
    private_key, public_key = request.getfixturevalue(keypair)
    payload = full_payload()
    del payload["data"]["attributes"][missing]
    certificate = _make_plain_certificate(scheme, private_key, payload)

    with pytest.raises(ValueError, match=missing):
        MachineFile.parse(certificate).verify(
            _public_key_bytes(scheme, public_key), scheme, fingerprint=FINGERPRINT, now=NOW
        )


@pytest.mark.parametrize("field", ["owner_id", "group_id", "environment_id"])
def test_the_optional_ids_may_be_null_or_absent(ed25519_keypair: Any, field: str) -> None:
    private_key, public_key = ed25519_keypair
    scheme = LicenseScheme.ED25519_SIGN
    for payload in (full_payload(**{field: None}), _without(full_payload(), field)):
        machine = MachineFile.parse(_make_plain_certificate(scheme, private_key, payload)).verify(
            _public_key_bytes(scheme, public_key), scheme, fingerprint=FINGERPRINT, now=NOW
        )
        assert getattr(machine, field) is None


def _without(payload: dict[str, Any], field: str) -> dict[str, Any]:
    del payload["data"]["attributes"][field]
    return payload
