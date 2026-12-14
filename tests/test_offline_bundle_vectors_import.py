"""The server's bundle vectors, imported end to end through an activator with injected state."""

from __future__ import annotations

from typing import Any

import pytest

from tamga.checkout.key_set import SigningKeySet
from tamga.offline import (
    MemoryStateBackend,
    OfflineActivator,
    OfflineBundleInvalid,
    OfflineConfig,
    OfflineConfigError,
    OfflineState,
    RequestKind,
)
from tamga.offline.state import Installed, Pending, Sealer, StateRecord
from tests.offline_support import load_vectors

VECTORS = load_vectors("offline-bundle-v1.json")
OK = [c for c in VECTORS["cases"] if c["expect"] == "ok"]
REFUSED = [c for c in VECTORS["cases"] if c["expect"] != "ok"]
LICENSE_KEY = VECTORS["licence_key"]
FINGERPRINT = VECTORS["fingerprint"]


def activator_for(case: dict[str, Any], clock: int, record: StateRecord) -> OfflineActivator:
    attributes = case["payload"]["data"]["attributes"]
    backend = MemoryStateBackend()
    sealer = Sealer(LICENSE_KEY, attributes["account_id"], attributes["product_id"], FINGERPRINT)
    backend.store(sealer.seal(record))
    return OfflineActivator(
        OfflineConfig(
            account_id=attributes["account_id"],
            product_id=attributes["product_id"],
            license_key=LICENSE_KEY,
            fingerprint=FINGERPRINT,
            trusted_keys=SigningKeySet.from_public_keys(case["trusted_keys"]),
            state=backend,
            clock=lambda: clock,
        )
    )


def record_for(case: dict[str, Any]) -> StateRecord:
    payload = case["payload"]
    attributes, iat = payload["data"]["attributes"], payload["meta"]["iat"]
    kind = RequestKind(attributes["kind"])
    installed = None
    if kind is RequestKind.RENEW:
        installed = Installed(
            bundle="older",
            jti="older-jti",
            iat=iat - 10,
            exp=None,
            license_id=attributes["license_id"],
            machine_id=attributes["machine_id"],
        )
    return StateRecord(
        pending=Pending(
            kind=kind,
            nonce=attributes["request_nonce"],
            digest=attributes["request_digest"],
            text="tor1.unused",
            created=iat,
            license_id=None,
            machine_id=None,
        ),
        installed=installed,
    )


# Named defects in the vendored vectors, pinned until the API repository regenerates them (PR-A1).
# `valid_renew_without_exp` is a valid envelope, but its machine file carries exp 1796083200 while
# `meta.exp` is absent, so the "bundle exp is the machine file's exp" cross-check correctly
# refuses it. The pin below FAILS once the vector is fixed: then re-copy the fixtures, delete this
# set and let the case join the ordinary valid-import test.
ENVELOPE_ONLY = {"valid_renew_without_exp"}


@pytest.mark.parametrize(
    "case", [c for c in OK if c["name"] not in ENVELOPE_ONLY], ids=lambda c: c["name"]
)
def test_every_valid_server_bundle_imports_and_verifies(case: dict[str, Any]) -> None:
    payload = case["payload"]
    clock = payload["meta"]["iat"] + 10
    activator = activator_for(case, clock, record_for(case))

    verified = activator.import_bundle(case["bundle"])

    assert verified.bundle.jti == payload["meta"]["jti"]
    assert verified.bundle.iat == payload["meta"]["iat"]
    assert verified.bundle.exp == payload["meta"].get("exp")
    assert verified.bundle.kind is RequestKind(payload["data"]["attributes"]["kind"])
    assert activator.verify_installed().bundle == verified.bundle


@pytest.mark.parametrize("name", sorted(ENVELOPE_ONLY))
def test_a_known_defective_vector_is_still_refused_for_disagreeing_with_its_machine_file(
    name: str,
) -> None:
    case = next(c for c in OK if c["name"] == name)
    activator = activator_for(case, case["payload"]["meta"]["iat"] + 10, record_for(case))

    with pytest.raises(OfflineBundleInvalid):
        activator.import_bundle(case["bundle"])


def test_an_empty_trusted_set_cannot_even_configure_an_activator() -> None:
    case = next(c for c in REFUSED if c["name"] == "empty_trusted_set")

    with pytest.raises(OfflineConfigError):
        activator_for({**OK[0], "trusted_keys": case["trusted_keys"]}, 0, StateRecord())


@pytest.mark.parametrize(
    "case",
    [c for c in REFUSED if c["name"] != "empty_trusted_set"],
    ids=lambda c: c["name"],
)
def test_a_refused_server_bundle_is_never_installed(case: dict[str, Any]) -> None:
    donor = {**OK[0], "trusted_keys": case["trusted_keys"]}
    activator = activator_for(donor, OK[0]["payload"]["meta"]["iat"] + 10, record_for(OK[0]))

    with pytest.raises(OfflineBundleInvalid):
        activator.import_bundle(case["bundle"])

    assert activator.status().state is OfflineState.PENDING
