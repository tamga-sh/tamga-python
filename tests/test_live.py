"""Integration group against a real Tamga server.

Runs only when ``TAMGA_TEST_URL``, ``TAMGA_TEST_ACCOUNT`` and
``TAMGA_TEST_LICENSE_KEY`` are set.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from tamga import InstallationIdentity, TamgaClient, TamgaConfig
from tamga.transport import LicenseAuth

_URL = os.environ.get("TAMGA_TEST_URL")
_ACCOUNT = os.environ.get("TAMGA_TEST_ACCOUNT")
_KEY = os.environ.get("TAMGA_TEST_LICENSE_KEY")

pytestmark = pytest.mark.skipif(
    not (_URL and _ACCOUNT and _KEY),
    reason="needs a live server: set TAMGA_TEST_URL, TAMGA_TEST_ACCOUNT, TAMGA_TEST_LICENSE_KEY",
)


def test_activate_beat_twice_and_deactivate(tmp_path: Path) -> None:
    assert _URL and _ACCOUNT and _KEY
    config = TamgaConfig(account_id=_ACCOUNT, host=_URL, default_auth=LicenseAuth(key=_KEY))
    identity = InstallationIdentity.from_file(tmp_path / "identity.json")

    with TamgaClient(config) as client:
        validated = client.licenses.validate_by_key(_KEY)
        assert validated.license is not None, validated.meta
        license_id = validated.license.id
        machine = client.machines.activate_machine(license_id, identity.fingerprint())
        try:
            first = client.machines.ping_heartbeat_with_sequence(machine.id, identity)
            second = client.machines.ping_heartbeat_with_sequence(machine.id, identity)
            assert first.sequence_status == "ENROLLED"
            assert second.sequence_status == "OK"
        finally:
            client.machines.delete(machine.id)
