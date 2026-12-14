"""Bundles minted by the Tamga API's own encoders: real encrypted files, imported end to end."""

from __future__ import annotations

import json
from typing import Any

import pytest

from tamga.checkout.errors import OfflineVerificationError
from tamga.checkout.key_set import SigningKeySet
from tamga.offline import (
    MemoryStateBackend,
    OfflineActivator,
    OfflineBundleOutdated,
    OfflineConfig,
    OfflineState,
    RequestKind,
)
from tamga.offline.request import request_digest
from tamga.offline.state import Pending, Sealer, StateRecord
from tests.offline_support import FIXTURES

DIRECTORY = FIXTURES / "server-minted"
MANIFEST = json.loads((DIRECTORY / "manifest.json").read_text(encoding="utf-8"))
CASES = MANIFEST["cases"]


class Device:
    """One device that answers the manifest's requests with the minted bundles."""

    def __init__(self, fingerprint: str | None = None) -> None:
        self.fingerprint = fingerprint or MANIFEST["fingerprint"]
        self.now = 0
        self.backend = MemoryStateBackend()
        self.sealer = Sealer(
            MANIFEST["license_key"],
            MANIFEST["account_id"],
            MANIFEST["product_id"],
            self.fingerprint,
        )
        self.activator = OfflineActivator(
            OfflineConfig(
                account_id=MANIFEST["account_id"],
                product_id=MANIFEST["product_id"],
                license_key=MANIFEST["license_key"],
                fingerprint=self.fingerprint,
                trusted_keys=SigningKeySet.from_public_keys([MANIFEST["public_key_b64"]]),
                state=self.backend,
                clock=lambda: self.now,
            )
        )

    def pend(self, name: str) -> None:
        """Make the request the case answers the pending one (its nonce is fixed, not random)."""
        case = CASES[name]
        assert request_digest(case["request_text"]) == case["request_digest"]
        kind = RequestKind(case["kind"])
        blob = self.backend.load()
        record = self.sealer.open(blob) if blob is not None else StateRecord()
        renew = kind is RequestKind.RENEW
        pending = Pending(
            kind=kind,
            nonce=case["request_nonce"],
            digest=case["request_digest"],
            text=case["request_text"],
            created=case["iat"] - 5,
            license_id=MANIFEST["license_id"] if renew else None,
            machine_id=MANIFEST["machine_id"] if renew else None,
        )
        from dataclasses import replace

        self.backend.store(self.sealer.seal(replace(record, pending=pending)))

    def import_case(self, name: str) -> Any:
        case = CASES[name]
        self.pend(name)
        self.now = case["valid_at"]
        text = (DIRECTORY / case["bundle_file"]).read_text(encoding="utf-8")
        return self.activator.import_bundle(text)


def test_the_manifest_lists_every_documented_case() -> None:
    assert set(CASES) == {
        "activate_valid",
        "activate_wrong_fingerprint",
        "renew_older_than_activation",
        "renew_valid",
    }


@pytest.mark.parametrize("name", sorted(CASES))
def test_a_request_file_is_its_text_plus_one_newline(name: str) -> None:
    case = CASES[name]

    assert (DIRECTORY / case["request_file"]).read_bytes() == case["request_text"].encode() + b"\n"


def test_the_minted_activation_imports_and_verifies_at_a_later_start() -> None:
    device = Device()

    verified = device.import_case("activate_valid")

    case = CASES["activate_valid"]
    assert verified.bundle.jti == case["jti"]
    assert verified.bundle.exp == case["exp"]
    assert verified.bundle.iat == case["iat"]
    assert verified.bundle.license_id == MANIFEST["license_id"]
    assert verified.bundle.machine_id == MANIFEST["machine_id"]
    assert verified.bundle.kid == MANIFEST["kid"]
    assert device.activator.status().state is OfflineState.INSTALLED
    assert device.activator.status().expires_at == case["exp"]
    device.now = case["valid_at"] + 86_400
    assert device.activator.verify_installed().bundle.jti == case["jti"]


def test_a_minted_renewal_replaces_the_activation() -> None:
    device = Device()
    device.import_case("activate_valid")

    renewed = device.import_case("renew_valid")

    assert renewed.bundle.jti == CASES["renew_valid"]["jti"]
    assert renewed.bundle.kind is RequestKind.RENEW
    assert device.activator.status().expires_at == CASES["renew_valid"]["exp"]


def test_a_minted_renewal_older_than_the_activation_is_outdated_and_changes_nothing() -> None:
    device = Device()
    device.import_case("activate_valid")

    with pytest.raises(OfflineBundleOutdated):
        device.import_case("renew_older_than_activation")

    device.now = CASES["activate_valid"]["valid_at"]
    assert device.activator.verify_installed().bundle.jti == CASES["activate_valid"]["jti"]


def test_a_minted_bundle_on_another_device_is_refused_and_installs_nothing() -> None:
    device = Device(MANIFEST["other_fingerprint"])

    with pytest.raises(OfflineVerificationError) as caught:
        device.import_case("activate_wrong_fingerprint")

    assert caught.value.code == "FINGERPRINT_MISMATCH"
    assert device.activator.status().state is OfflineState.PENDING
