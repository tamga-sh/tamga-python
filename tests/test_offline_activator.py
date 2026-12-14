"""The offline activator: lifecycle, import order, verification and the clock."""

from __future__ import annotations

import json
import pickle
import random
import sys
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from tamga.checkout.errors import (
    FileNotYetValid,
    FingerprintMismatch,
    LicenseMismatch,
    OfflineVerificationError,
)
from tamga.checkout.key_set import SigningKeySet
from tamga.checkout.license_file import LicenseFileExpired
from tamga.models.signing_key import RETIRED_STATUS
from tamga.offline import (
    ClockRollback,
    MachineInfo,
    OfflineActivator,
    OfflineAlreadyInstalled,
    OfflineBundleInvalid,
    OfflineBundleOutdated,
    OfflineBundleRevoked,
    OfflineConfigError,
    OfflineNonceMismatch,
    OfflineNoPendingRequest,
    OfflineReceiptLimit,
    OfflineState,
    RequestKind,
    StateBackendError,
    StateMissing,
    StateTampered,
)
from tamga.offline.request import MAX_REQUEST_BYTES
from tamga.offline.state import MAX_RECEIPTS, Installed, Receipt
from tamga.testing import MlDsaTestKey
from tests.offline_flow import (
    DEFAULT_ACCOUNT_ID,
    DEFAULT_LICENSE_ID,
    DEFAULT_PRODUCT_ID,
    SECRET_KEY,
    T0,
    Flow,
    edited_bundle,
)

DAY = 24 * 3600


def decode_request(text: str) -> dict[str, Any]:
    import base64

    body = text[5:]
    loaded = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    assert isinstance(loaded, dict)
    return loaded


# --- configuration ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "changes",
    [
        {"account_id": "nope"},
        {"account_id": DEFAULT_ACCOUNT_ID.upper()},
        {"product_id": 5},
        {"license_id": "x"},
        {"license_key": ""},
        {"license_key": None},
        {"fingerprint": ""},
        {"fingerprint": "a\x00b"},
        {"fingerprint": "f" * 256},
        {"trusted_keys": SigningKeySet([])},
        {"rollback_tolerance": 59},
        {"rollback_tolerance": 3601},
        {"rollback_tolerance": True},
        {"page_base_url": "ftp://x"},
        {"page_base_url": "https://x.example/?q=1"},
        {"page_base_url": "https://x.example/#f"},
        {"page_base_url": "https://x .example"},
        {"page_base_url": "https://"},
        {"page_base_url": "console.example.com"},
        {"clock": 5},
    ],
    ids=lambda c: ",".join(f"{k}={str(v)[:14]!r}" for k, v in c.items()),
)
def test_an_unusable_configuration_is_refused(changes: dict[str, Any]) -> None:
    with pytest.raises(OfflineConfigError):
        Flow().activator(**changes)


def test_the_tolerance_bounds_are_inclusive() -> None:
    Flow().activator(rollback_tolerance=60)
    Flow().activator(rollback_tolerance=3600)


def test_verify_options_may_not_name_another_product_and_always_require_encryption() -> None:
    from tamga.checkout.options import LicenseVerifyOptions

    flow = Flow()
    with pytest.raises(OfflineConfigError):
        flow.activator(verify_options=LicenseVerifyOptions(expected_product_id=DEFAULT_LICENSE_ID))
    flow.activator(
        verify_options=LicenseVerifyOptions(expected_product_id=DEFAULT_PRODUCT_ID.upper())
    )


def test_a_policy_restriction_is_enforced_on_import() -> None:
    from tamga.checkout.errors import PolicyMismatch
    from tamga.checkout.options import LicenseVerifyOptions

    flow = Flow()
    activator = flow.activator(
        verify_options=LicenseVerifyOptions(expected_policy_ids=[DEFAULT_ACCOUNT_ID])
    )
    request = activator.create_request(RequestKind.ACTIVATE)

    with pytest.raises(PolicyMismatch):
        activator.import_bundle(flow.bundle_for(request))


def test_the_default_state_backend_is_the_file_backend(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    flow = Flow()

    activator = flow.activator(state=None)
    activator.create_request(RequestKind.ACTIVATE)

    assert any(tmp_path.rglob("offline-state-python-v1.bin"))


def test_the_licence_key_and_fingerprint_never_appear_in_any_representation() -> None:
    flow = Flow()
    activator = flow.activator()
    config = flow.config()
    activator.create_request(RequestKind.ACTIVATE)
    shown = [repr(config), str(config), repr(activator), str(activator), repr(activator._cfg)]
    shown += [
        repr(activator._cfg.license_key),
        f"{activator._cfg.license_key}",
        repr(activator._sealer),
    ]

    for text in shown:
        assert SECRET_KEY not in text
        assert flow.fingerprint not in text
    with pytest.raises(TypeError):
        pickle.dumps(activator._cfg.license_key)


def test_the_licence_key_is_not_in_any_error_message() -> None:
    flow = Flow()
    activator = flow.activator()
    errors: list[BaseException] = []
    for action in (
        lambda: activator.import_bundle("garbage"),
        lambda: activator.import_bundle(
            flow.bundle_for(activator.create_request(RequestKind.ACTIVATE), iat=T0 + 500)
        ),
        lambda: Flow().activator(license_key=""),
        lambda: activator.create_request(RequestKind.DEACTIVATE),
        lambda: Flow(fingerprint="x" * 300).activator(),
    ):
        try:
            action()
        except Exception as exc:
            errors.append(exc)
    assert len(errors) == 5

    for error in errors:
        assert SECRET_KEY not in str(error)
        assert SECRET_KEY not in repr(error)
        assert flow.fingerprint not in str(error)


# --- requests ---------------------------------------------------------------------------


def test_an_activation_request_has_the_contract_shape() -> None:
    flow = Flow(license_id=DEFAULT_LICENSE_ID)
    activator = flow.activator()

    request = activator.create_request(
        RequestKind.ACTIVATE, MachineInfo(name="Lab 1", hostname="lab1", cores=8)
    )

    payload = decode_request(request.text)
    assert payload["kind"] == "activate"
    assert payload["account_id"] == DEFAULT_ACCOUNT_ID
    assert payload["product_id"] == DEFAULT_PRODUCT_ID
    assert payload["license_id"] == DEFAULT_LICENSE_ID
    assert payload["machine_id"] is None
    assert payload["fingerprint"] == flow.fingerprint
    assert payload["fingerprint_meta"] == {"scheme": "custom"}
    assert payload["machine"] == {"name": "Lab 1", "hostname": "lab1", "cores": 8}
    assert payload["iat"] == T0
    assert payload["sdk"].startswith("tamga-python/")
    assert len(request.text.encode()) <= MAX_REQUEST_BYTES
    assert (
        request.url == f"https://console.example.com/{DEFAULT_ACCOUNT_ID}/activate#r={request.text}"
    )
    assert request.file_name.startswith("tamga-activate-")


def test_a_detected_fingerprint_sends_its_source_and_never_its_strength() -> None:
    from tamga.fingerprint.hardware.model import HardwareFingerprint, Source, Strength

    flow = Flow()
    detected = HardwareFingerprint(
        value="a" * 64, source=next(iter(Source)), strength=next(iter(Strength))
    )
    request = flow.activator(fingerprint=detected).create_request(RequestKind.ACTIVATE)

    meta = decode_request(request.text)["fingerprint_meta"]
    assert set(meta) <= {"scheme", "source"}
    assert "strength" not in meta
    assert decode_request(request.text)["fingerprint"] == "a" * 64


def test_creating_the_same_kind_twice_returns_the_same_request_even_after_a_restart() -> None:
    flow = Flow()
    first = flow.activator().create_request(RequestKind.ACTIVATE)

    flow.clock.now += 100
    again = flow.activator().create_request(RequestKind.ACTIVATE, MachineInfo(name="other"))

    assert again == first
    assert flow.activator().pending_request() == first
    assert flow.backend.stores == 1


def test_pending_request_is_refused_when_nothing_is_pending() -> None:
    with pytest.raises(OfflineNoPendingRequest):
        Flow().activator().pending_request()


def test_discard_pending_drops_the_request_and_is_idempotent() -> None:
    flow = Flow()
    activator = flow.activator()
    first = activator.create_request(RequestKind.ACTIVATE)

    activator.discard_pending()
    activator.discard_pending()

    with pytest.raises(OfflineNoPendingRequest):
        activator.pending_request()
    assert activator.create_request(RequestKind.ACTIVATE).nonce != first.nonce


def test_a_request_expires_after_thirty_days() -> None:
    flow = Flow()
    activator = flow.activator()
    first = activator.create_request(RequestKind.ACTIVATE)

    flow.clock.now = T0 + 30 * DAY
    assert activator.pending_request() == first
    flow.clock.now = T0 + 30 * DAY + 1
    with pytest.raises(OfflineNoPendingRequest):
        activator.pending_request()
    assert activator.status().state is OfflineState.NONE
    assert activator.create_request(RequestKind.ACTIVATE).nonce != first.nonce


def test_create_request_refuses_a_deactivate_kind() -> None:
    with pytest.raises(OfflineConfigError, match="create_deactivation_receipt"):
        Flow().activator().create_request(RequestKind.DEACTIVATE)


def test_a_request_the_server_would_refuse_is_refused_before_it_is_stored() -> None:
    from tamga.offline import InvalidOfflineRequest

    flow = Flow()
    with pytest.raises(InvalidOfflineRequest):
        flow.activator().create_request(RequestKind.ACTIVATE, MachineInfo(name="   "))

    assert flow.backend.stores == 0


def test_a_renewal_needs_an_installed_bundle() -> None:
    with pytest.raises(StateMissing):
        Flow().activator().create_request(RequestKind.RENEW)


def test_activation_while_installed_is_refused_at_request_time() -> None:
    flow = Flow()
    activator = flow.activator()
    flow.activate(activator)

    with pytest.raises(OfflineAlreadyInstalled) as caught:
        activator.create_request(RequestKind.ACTIVATE)
    assert caught.value.code == "OFFLINE_ALREADY_INSTALLED"


# --- import -----------------------------------------------------------------------------


def test_the_happy_path_installs_verifies_and_clears_the_pending_request() -> None:
    flow = Flow()
    activator = flow.activator()

    _, verified = flow.activate(activator, ttl=3600)

    assert verified.bundle.kind is RequestKind.ACTIVATE
    assert verified.bundle.iat == T0
    assert verified.bundle.exp == T0 + 3600
    assert verified.trusted_now == T0
    assert verified.license.license.id == DEFAULT_LICENSE_ID
    status = activator.status()
    assert status.state is OfflineState.INSTALLED
    assert status.pending_kind is None
    assert status.expires_at == T0 + 3600
    assert status.receipt_outstanding is False
    again = activator.verify_installed()
    assert again.bundle == verified.bundle
    with pytest.raises(OfflineNoPendingRequest):
        activator.pending_request()


def test_a_bundle_without_an_expiry_installs_with_no_expiry() -> None:
    flow = Flow()
    activator = flow.activator()

    _, verified = flow.activate(activator, ttl=None)

    assert verified.bundle.exp is None
    assert activator.status().expires_at is None
    flow.clock.now += 100 * DAY
    activator.verify_installed()


def test_the_same_bundle_cannot_be_imported_twice() -> None:
    flow = Flow()
    activator = flow.activator()
    bundle, _ = flow.activate(activator)

    with pytest.raises(OfflineNoPendingRequest):
        activator.import_bundle(bundle)


def test_an_import_with_no_request_pending_is_refused() -> None:
    flow = Flow()
    request = flow.activator().create_request(RequestKind.ACTIVATE)
    bundle = flow.bundle_for(request)

    with pytest.raises(OfflineNoPendingRequest):
        Flow(key=flow.key).activator().import_bundle(bundle)


def test_a_bundle_for_an_older_request_is_a_nonce_mismatch() -> None:
    flow = Flow()
    activator = flow.activator()
    old = activator.create_request(RequestKind.ACTIVATE)
    old_bundle = flow.bundle_for(old)
    activator.discard_pending()
    activator.create_request(RequestKind.ACTIVATE)

    with pytest.raises(OfflineNonceMismatch) as caught:
        activator.import_bundle(old_bundle)
    assert caught.value.code == "OFFLINE_NONCE_MISMATCH"


def test_a_bundle_that_answers_a_different_kind_is_a_nonce_mismatch() -> None:
    flow = Flow()
    activator = flow.activator()
    request = activator.create_request(RequestKind.ACTIVATE)
    bundle = edited_bundle(flow, request, lambda p: p["data"]["attributes"].update(kind="renew"))

    with pytest.raises(OfflineNonceMismatch):
        activator.import_bundle(bundle)


@pytest.mark.parametrize(
    "edit",
    [
        lambda p: p["data"]["attributes"].update(request_nonce="A" * 43),
        lambda p: p["data"]["attributes"].update(request_digest="0" * 64),
    ],
)
def test_a_bundle_with_another_nonce_or_digest_is_a_mismatch(edit: Any) -> None:
    flow = Flow()
    activator = flow.activator()
    request = activator.create_request(RequestKind.ACTIVATE)

    with pytest.raises(OfflineNonceMismatch):
        activator.import_bundle(edited_bundle(flow, request, edit))


def test_a_bundle_issued_before_its_request_cannot_answer_it() -> None:
    flow = Flow()
    activator = flow.activator()
    request = activator.create_request(RequestKind.ACTIVATE)

    with pytest.raises(OfflineNonceMismatch):
        activator.import_bundle(flow.bundle_for(request, iat=T0 - 301))
    activator.import_bundle(flow.bundle_for(request, iat=T0 - 300))


def test_a_bundle_issued_in_the_future_is_refused_beyond_sixty_seconds() -> None:
    flow = Flow()
    activator = flow.activator()
    request = activator.create_request(RequestKind.ACTIVATE)

    with pytest.raises(FileNotYetValid):
        activator.import_bundle(flow.bundle_for(request, iat=T0 + 61))
    verified = activator.import_bundle(flow.bundle_for(request, iat=T0 + 60))
    assert verified.trusted_now == T0 + 60
    assert flow.record().high_water == T0 + 60


def test_a_validly_signed_bundle_bound_to_another_fingerprint_is_refused_by_name() -> None:
    flow = Flow()
    activator = flow.activator()
    request = activator.create_request(RequestKind.ACTIVATE)

    def other_machine(payload: dict[str, Any]) -> None:
        payload["data"]["attributes"]["fingerprint"] = "another-machine"

    with pytest.raises(FingerprintMismatch):
        activator.import_bundle(edited_bundle(flow, request, other_machine))


def test_a_bundle_of_another_account_or_product_is_the_opaque_error() -> None:
    flow = Flow()
    activator = flow.activator()
    request = activator.create_request(RequestKind.ACTIVATE)

    with pytest.raises(OfflineBundleInvalid):
        activator.import_bundle(
            edited_bundle(
                flow,
                request,
                lambda p: p["data"]["attributes"].update(account_id=DEFAULT_LICENSE_ID),
            )
        )
    with pytest.raises(OfflineBundleInvalid):
        activator.import_bundle(
            edited_bundle(
                flow,
                request,
                lambda p: p["data"]["attributes"].update(product_id=DEFAULT_LICENSE_ID),
            )
        )


def test_a_bundle_for_another_licence_is_refused_when_the_licence_is_configured() -> None:
    flow = Flow(license_id="018f2f3a-0000-7000-8000-0000000000f1")
    activator = flow.activator()
    request = activator.create_request(RequestKind.ACTIVATE)

    with pytest.raises(LicenseMismatch):
        activator.import_bundle(flow.bundle_for(request))


def test_a_bundle_signed_only_by_a_retired_key_is_refused_at_import() -> None:
    flow = Flow()
    retired = SigningKeySet([flow.key.signing_key(status=RETIRED_STATUS)])
    activator = flow.activator(trusted_keys=retired)
    request = activator.create_request(RequestKind.ACTIVATE)

    with pytest.raises(OfflineBundleInvalid):
        activator.import_bundle(flow.bundle_for(request))


def test_a_bundle_signed_by_an_unknown_key_is_refused() -> None:
    flow = Flow()
    activator = flow.activator()
    request = activator.create_request(RequestKind.ACTIVATE)
    stranger = Flow(key=MlDsaTestKey.generate())

    with pytest.raises(OfflineBundleInvalid):
        activator.import_bundle(stranger.bundle_for(request))


@pytest.mark.parametrize(
    "edit",
    [
        lambda p: p["data"]["attributes"].update(license_id=DEFAULT_ACCOUNT_ID),
        lambda p: p["data"]["attributes"].update(machine_id=DEFAULT_ACCOUNT_ID),
        lambda p: p["meta"].update(exp=p["meta"]["exp"] + 1),
        lambda p: p["meta"].pop("exp"),
    ],
    ids=["license-id", "machine-id", "exp-later", "exp-removed"],
)
def test_a_bundle_that_disagrees_with_its_own_files_is_refused(edit: Any) -> None:
    flow = Flow()
    activator = flow.activator()
    request = activator.create_request(RequestKind.ACTIVATE)

    with pytest.raises(OfflineBundleInvalid):
        activator.import_bundle(edited_bundle(flow, request, edit))


def test_a_bundle_whose_files_are_not_encrypted_is_refused() -> None:
    from tamga.testing import build_license_file, build_machine_file

    flow = Flow()
    activator = flow.activator()
    request = activator.create_request(RequestKind.ACTIVATE)

    def plain(payload: dict[str, Any]) -> None:
        from tamga.testing import license_payload, machine_payload

        attributes = payload["data"]["attributes"]
        attributes["license_file"] = build_license_file(
            flow.key, license_payload(flow.key, iat=T0), license_key=SECRET_KEY, encrypted=False
        )
        attributes["machine_file"] = build_machine_file(
            flow.key,
            machine_payload(flow.key, iat=T0),
            license_key=SECRET_KEY,
            fingerprint=flow.fingerprint,
            encrypted=False,
        )

    with pytest.raises(OfflineVerificationError) as caught:
        activator.import_bundle(edited_bundle(flow, request, plain))
    assert caught.value.code == "ENCRYPTION_REQUIRED"


def test_an_expired_bundle_is_refused_at_import() -> None:
    flow = Flow()
    activator = flow.activator()
    request = activator.create_request(RequestKind.ACTIVATE)

    with pytest.raises(LicenseFileExpired):
        activator.import_bundle(flow.bundle_for(request, iat=T0 - 300, ttl=100))
    assert activator.status().state is OfflineState.PENDING


def test_a_failed_import_changes_nothing() -> None:
    flow = Flow()
    activator = flow.activator()
    request = activator.create_request(RequestKind.ACTIVATE)
    before = flow.backend.inner.load()

    with pytest.raises(OfflineBundleInvalid):
        activator.import_bundle("garbage")
    with pytest.raises(OfflineNonceMismatch):
        activator.import_bundle(
            edited_bundle(
                flow, request, lambda p: p["data"]["attributes"].update(request_nonce="A" * 43)
            )
        )

    assert flow.backend.inner.load() == before


def test_an_activation_bundle_while_one_is_installed_is_refused_at_import() -> None:
    flow = Flow()
    activator = flow.activator()
    flow.activate(activator)
    request = activator.create_request(RequestKind.RENEW)
    record = flow.record()
    assert record.pending is not None
    flow.inject(replace(record, pending=replace(record.pending, kind=RequestKind.ACTIVATE)))
    bundle = edited_bundle(flow, request, lambda p: p["data"]["attributes"].update(kind="activate"))
    flow.clock.now += 10

    with pytest.raises(OfflineAlreadyInstalled):
        activator.import_bundle(bundle)


def test_a_failing_store_on_import_installs_nothing() -> None:
    flow = Flow()
    activator = flow.activator()
    request = activator.create_request(RequestKind.ACTIVATE)
    flow.backend.fail_store = OSError("disk full")

    with pytest.raises(StateBackendError):
        activator.import_bundle(flow.bundle_for(request))
    flow.backend.fail_store = None

    assert activator.status().state is OfflineState.PENDING


def test_the_import_reads_the_clock_exactly_once() -> None:
    flow = Flow()
    activator = flow.activator()
    request = activator.create_request(RequestKind.ACTIVATE)
    bundle = flow.bundle_for(request)
    flow.clock.reads = 0

    activator.import_bundle(bundle)

    assert flow.clock.reads == 1


def test_parsers_survive_garbage_without_any_exception_but_the_opaque_one() -> None:
    flow = Flow()
    activator = flow.activator()
    activator.create_request(RequestKind.ACTIVATE)
    generator = random.Random(2026)
    samples = [
        "".join(chr(generator.randrange(0x20, 0x2FF)) for _ in range(generator.randrange(0, 200)))
        for _ in range(200)
    ]
    samples += [
        "-----BEGIN TAMGA OFFLINE BUNDLE-----\n"
        + "".join(
            generator.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=\n")
            for _ in range(n)
        )
        + "\n-----END TAMGA OFFLINE BUNDLE-----"
        for n in range(0, 400, 7)
    ]

    for sample in samples:
        with pytest.raises(OfflineBundleInvalid):
            activator.import_bundle(sample)


# --- renewal ---------------------------------------------------------------------------


def renew(flow: Flow, activator: Any, **params: Any) -> Any:
    request = activator.create_request(RequestKind.RENEW)
    return activator.import_bundle(flow.bundle_for(request, **params))


def test_a_renewal_carries_the_installed_ids_and_replaces_the_bundle() -> None:
    flow = Flow()
    activator = flow.activator()
    _, first = flow.activate(activator)
    flow.clock.now += 1000

    request = activator.create_request(RequestKind.RENEW)
    payload = decode_request(request.text)
    assert payload["kind"] == "renew"
    assert payload["license_id"] == first.bundle.license_id
    assert payload["machine_id"] == first.bundle.machine_id
    assert activator.status().pending_kind is RequestKind.RENEW
    second = activator.import_bundle(flow.bundle_for(request, iat=flow.clock.now))

    assert second.bundle.jti != first.bundle.jti
    assert second.bundle.iat == T0 + 1000
    assert activator.status().state is OfflineState.INSTALLED
    assert activator.verify_installed().bundle.jti == second.bundle.jti


def test_a_renewal_that_is_not_newer_is_outdated() -> None:
    flow = Flow()
    activator = flow.activator()
    flow.activate(activator)
    request = activator.create_request(RequestKind.RENEW)

    with pytest.raises(OfflineBundleOutdated) as caught:
        activator.import_bundle(flow.bundle_for(request, iat=T0))
    assert caught.value.code == "OFFLINE_BUNDLE_OUTDATED"


def test_a_renewal_for_another_seat_is_outdated() -> None:
    flow = Flow()
    activator = flow.activator()
    flow.activate(activator)
    flow.clock.now += 10
    request = activator.create_request(RequestKind.RENEW)

    with pytest.raises(OfflineBundleOutdated):
        activator.import_bundle(
            flow.bundle_for(request, machine_id="018f2f3a-0000-7000-8000-0000000000e2")
        )


# --- deactivation ------------------------------------------------------------------------


def test_deactivation_removes_the_bundle_before_returning_the_receipt() -> None:
    flow = Flow()
    activator = flow.activator()
    _, verified = flow.activate(activator)

    receipt = activator.create_deactivation_receipt()

    payload = decode_request(receipt.request.text)
    assert payload["kind"] == "deactivate"
    assert payload["license_id"] == verified.bundle.license_id
    assert payload["machine_id"] == verified.bundle.machine_id
    with pytest.raises(StateMissing):
        activator.verify_installed()
    status = activator.status()
    assert status.state is OfflineState.TOMBSTONED
    assert status.receipt_outstanding is True
    [listed] = activator.pending_receipts()
    assert listed == receipt
    assert listed.jti == verified.bundle.jti


def test_a_receipt_is_asked_for_again_until_it_is_cleared() -> None:
    flow = Flow()
    activator = flow.activator()
    _, verified = flow.activate(activator)
    receipt = activator.create_deactivation_receipt()

    assert activator.create_deactivation_receipt() == receipt
    activator.clear_deactivation_receipt("unknown")
    assert len(activator.pending_receipts()) == 1
    activator.clear_deactivation_receipt(verified.bundle.jti)

    assert activator.pending_receipts() == []
    status = activator.status()
    assert status.state is OfflineState.TOMBSTONED
    assert status.receipt_outstanding is False
    with pytest.raises(StateMissing):
        activator.create_deactivation_receipt()


def test_deactivate_then_activate_then_deactivate_keeps_both_receipts_of_two_machines() -> None:
    flow = Flow()
    activator = flow.activator()
    _, first = flow.activate(activator)
    first_receipt = activator.create_deactivation_receipt()
    flow.clock.now += 10
    _, second = flow.activate(activator, machine_id=OTHER_MACHINE_ID)
    assert activator.status().receipt_outstanding is True
    second_receipt = activator.create_deactivation_receipt()

    listed = activator.pending_receipts()

    assert [r.jti for r in listed] == [first.bundle.jti, second.bundle.jti]
    assert listed == [first_receipt, second_receipt]
    with pytest.raises(StateMissing):
        activator.verify_installed()
    assert activator.create_deactivation_receipt() == second_receipt


OTHER_MACHINE_ID = "018f2f3a-0000-7000-8000-0000000000e2"


def test_importing_an_activation_for_the_same_machine_voids_its_pending_receipt() -> None:
    # A40: a receipt says "this device disabled itself"; once the device installs a bundle
    # for the same machine that is false, so the receipt must not stay submittable.
    flow = Flow()
    activator = flow.activator()
    flow.activate(activator)
    receipt = activator.create_deactivation_receipt()
    assert activator.pending_receipts() == [receipt]

    flow.clock.now += 10
    _, second = flow.activate(activator)

    assert second.bundle.machine_id == receipt.machine_id
    assert activator.pending_receipts() == []
    assert activator.status().receipt_outstanding is False
    assert flow.record().receipts == ()


def test_importing_an_activation_keeps_the_receipts_of_other_machines() -> None:
    flow = Flow()
    activator = flow.activator()
    flow.activate(activator)
    receipt = activator.create_deactivation_receipt()

    flow.clock.now += 10
    flow.activate(activator, machine_id=OTHER_MACHINE_ID)

    assert activator.pending_receipts() == [receipt]
    assert activator.status().receipt_outstanding is True


def test_importing_a_renewal_voids_the_pending_receipts_of_that_machine() -> None:
    flow = Flow()
    activator = flow.activator()
    _, installed = flow.activate(activator)
    other = Receipt(
        jti="other-jti",
        nonce="n",
        digest="d",
        text="tor1.x",
        created=flow.clock.now,
        license_id="l",
        machine_id=OTHER_MACHINE_ID,
    )
    same = replace(
        other,
        jti="same-jti",
        license_id=installed.bundle.license_id,
        machine_id=installed.bundle.machine_id,
    )
    record = flow.record()
    flow.inject(replace(record, receipts=(same, other)))

    flow.clock.now += 10
    request = activator.create_request(RequestKind.RENEW)
    activator.import_bundle(flow.bundle_for(request))

    assert [r.jti for r in flow.record().receipts] == ["other-jti"]


def test_voiding_the_receipts_is_part_of_the_one_locked_write_of_the_import() -> None:
    flow = Flow()
    activator = flow.activator()
    flow.activate(activator)
    activator.create_deactivation_receipt()
    flow.clock.now += 10
    request = activator.create_request(RequestKind.ACTIVATE)
    bundle = flow.bundle_for(request)
    stores = flow.backend.stores

    activator.import_bundle(bundle)

    assert flow.backend.stores == stores + 1
    assert flow.backend.unlocked_stores == 0
    assert flow.record().receipts == ()


def test_activation_is_allowed_while_a_receipt_is_outstanding_and_leaves_it_alone() -> None:
    flow = Flow()
    activator = flow.activator()
    flow.activate(activator)
    receipt = activator.create_deactivation_receipt()

    activator.create_request(RequestKind.ACTIVATE)

    assert activator.pending_receipts() == [receipt]
    assert activator.status().state is OfflineState.PENDING


def test_a_deactivated_bundle_replayed_later_is_revoked_even_with_a_new_request_pending() -> None:
    flow = Flow()
    activator = flow.activator()
    bundle, _ = flow.activate(activator)
    activator.create_deactivation_receipt()

    with pytest.raises(OfflineBundleRevoked) as caught:
        activator.import_bundle(bundle)
    assert caught.value.code == "OFFLINE_BUNDLE_REVOKED"
    activator.create_request(RequestKind.ACTIVATE)
    with pytest.raises(OfflineBundleRevoked):
        activator.import_bundle(bundle)


def test_deactivation_drops_a_pending_renewal_but_not_a_pending_activation() -> None:
    flow = Flow()
    activator = flow.activator()
    flow.activate(activator)
    activator.create_request(RequestKind.RENEW)

    activator.create_deactivation_receipt()

    assert activator.status().pending_kind is None
    with pytest.raises(OfflineNoPendingRequest):
        activator.pending_request()


def test_the_seventeenth_receipt_is_refused_and_the_bundle_stays_installed() -> None:
    flow = Flow()
    activator = flow.activator()
    flow.activate(activator)
    record = flow.record()
    filler = Receipt(
        jti="j", nonce="n", digest="d", text="tor1.x", created=1, license_id="l", machine_id="m"
    )
    flow.inject(
        replace(record, receipts=tuple(replace(filler, jti=f"j{i}") for i in range(MAX_RECEIPTS)))
    )

    with pytest.raises(OfflineReceiptLimit) as caught:
        activator.create_deactivation_receipt()

    assert caught.value.code == "OFFLINE_RECEIPT_LIMIT"
    assert activator.verify_installed().bundle.kind is RequestKind.ACTIVATE


def test_a_failed_store_leaves_the_bundle_installed_and_no_receipt_is_returned() -> None:
    flow = Flow()
    activator = flow.activator()
    flow.activate(activator)
    flow.backend.fail_store = OSError("read-only")

    with pytest.raises(StateBackendError):
        activator.create_deactivation_receipt()
    flow.backend.fail_store = None

    assert activator.verify_installed().bundle.kind is RequestKind.ACTIVATE
    assert activator.pending_receipts() == []


def test_with_nothing_installed_and_no_receipt_there_is_nothing_to_deactivate() -> None:
    with pytest.raises(StateMissing):
        Flow().activator().create_deactivation_receipt()


def test_only_the_newest_sixteen_revoked_ids_are_remembered() -> None:
    flow = Flow()
    activator = flow.activator()
    first, _ = flow.activate(activator)
    ids = []
    for _ in range(17):
        ids.append(activator.pending_receipts())
        activator.create_deactivation_receipt()
        for receipt in activator.pending_receipts():
            activator.clear_deactivation_receipt(receipt.jti)
        flow.clock.now += 10
        flow.activate(activator)
    activator.create_deactivation_receipt()

    assert len(flow.record().tombstones) == 16
    with pytest.raises(OfflineNoPendingRequest):
        activator.import_bundle(first)


# --- verification, the clock and the state ------------------------------------------------


def test_nothing_installed_is_state_missing() -> None:
    with pytest.raises(StateMissing) as caught:
        Flow().activator().verify_installed()
    assert caught.value.code == "STATE_MISSING"


def test_an_expired_bundle_fails_verification_at_the_trusted_time() -> None:
    flow = Flow()
    activator = flow.activator()
    flow.activate(activator, ttl=3600)

    flow.clock.now = T0 + 3661
    with pytest.raises(LicenseFileExpired):
        activator.verify_installed()


def test_the_rollback_boundary_is_the_tolerance_exactly() -> None:
    flow = Flow()
    activator = flow.activator()
    flow.activate(activator)

    flow.clock.now = T0 - 300
    activator.verify_installed()
    flow.clock.now = T0 - 301
    with pytest.raises(ClockRollback) as caught:
        activator.verify_installed()
    assert caught.value.code == "CLOCK_ROLLBACK"
    assert caught.value.system_now == T0 - 301
    assert caught.value.high_water == T0
    with pytest.raises(ClockRollback):
        activator.trusted_now()


def test_a_configured_tolerance_moves_the_boundary() -> None:
    flow = Flow(tolerance=60)
    activator = flow.activator()
    flow.activate(activator)

    flow.clock.now = T0 - 60
    activator.verify_installed()
    flow.clock.now = T0 - 61
    with pytest.raises(ClockRollback):
        activator.verify_installed()


def test_the_trusted_time_never_goes_backwards_inside_the_tolerance() -> None:
    flow = Flow()
    activator = flow.activator()
    flow.activate(activator, ttl=None)
    flow.clock.now = T0 + 5000
    activator.verify_installed()

    flow.clock.now = T0 + 5000 - 200

    assert activator.trusted_now() == T0 + 5000


def test_the_time_mark_is_persisted_at_most_once_a_minute_and_kept_in_memory_between() -> None:
    flow = Flow(tolerance=60)
    activator = flow.activator()
    flow.activate(activator)
    stores = flow.backend.stores

    flow.clock.now = T0 + 59
    activator.verify_installed()
    assert flow.backend.stores == stores
    assert flow.record().high_water == T0
    flow.clock.now = T0 - 2
    with pytest.raises(ClockRollback):
        activator.verify_installed()

    flow.clock.now = T0 + 60
    activator.verify_installed()
    assert flow.backend.stores == stores + 1
    assert flow.record().high_water == T0 + 60


def test_a_failure_to_persist_the_time_mark_fails_the_verification() -> None:
    flow = Flow()
    activator = flow.activator()
    flow.activate(activator)
    flow.backend.fail_store = OSError("read-only file system")

    flow.clock.now = T0 + 120
    with pytest.raises(StateBackendError):
        activator.verify_installed()


def test_verification_reads_the_clock_exactly_once() -> None:
    flow = Flow()
    activator = flow.activator()
    flow.activate(activator)
    flow.clock.reads = 0

    activator.verify_installed()

    assert flow.clock.reads == 1


def test_a_bundle_issued_after_the_trusted_time_is_not_yet_valid() -> None:
    flow = Flow()
    activator = flow.activator()
    flow.activate(activator)
    record = flow.record()
    flow.inject(replace(record, high_water=0))

    flow.clock.now = T0 - 120
    fresh = flow.activator()
    with pytest.raises(FileNotYetValid):
        fresh.verify_installed()


def test_importing_a_renewal_is_the_way_out_of_a_stuck_rollback() -> None:
    flow = Flow()
    activator = flow.activator()
    flow.activate(activator, ttl=None)
    flow.clock.now = T0 + 10_000
    activator.verify_installed()
    flow.clock.now = T0 + 20
    with pytest.raises(ClockRollback):
        activator.verify_installed()
    request = activator.create_request(RequestKind.RENEW)

    verified = activator.import_bundle(flow.bundle_for(request, iat=T0 + 20))

    assert verified.trusted_now == T0 + 20
    assert flow.record().high_water == T0 + 20
    assert activator.verify_installed().bundle.iat == T0 + 20
    assert activator.trusted_now() == T0 + 20


def test_a_bundle_signed_by_a_retired_key_keeps_verifying_after_a_rotation() -> None:
    flow = Flow()
    activator = flow.activator()
    flow.activate(activator)
    new_key = MlDsaTestKey.generate()
    rotated = SigningKeySet([new_key.signing_key(), flow.key.signing_key(status=RETIRED_STATUS)])

    assert (
        flow.activator(trusted_keys=rotated).verify_installed().bundle.kind is RequestKind.ACTIVATE
    )
    with pytest.raises(OfflineBundleInvalid):
        flow.activator(trusted_keys=SigningKeySet([new_key.signing_key()])).verify_installed()


def test_a_flipped_byte_in_the_stored_state_is_tampering_everywhere() -> None:
    flow = Flow()
    activator = flow.activator()
    flow.activate(activator)
    blob = bytearray(flow.backend.inner.load() or b"")
    blob[20] ^= 1
    flow.backend.inner.store(bytes(blob))

    for call in (
        activator.verify_installed,
        activator.status,
        activator.trusted_now,
        activator.pending_receipts,
        activator.create_deactivation_receipt,
        activator.discard_pending,
        lambda: activator.create_request(RequestKind.RENEW),
        lambda: activator.import_bundle("x"),
    ):
        with pytest.raises((StateTampered, OfflineBundleInvalid)):
            call()


def test_state_sealed_for_another_licence_key_is_tampering() -> None:
    flow = Flow()
    flow.activate(flow.activator())

    with pytest.raises(StateTampered):
        Flow(
            key=flow.key, backend=flow.backend, license_key="ANOTHER-KEY"
        ).activator().verify_installed()


def test_activation_recovers_from_a_damaged_state_and_forgets_the_time_mark() -> None:
    flow = Flow()
    activator = flow.activator()
    flow.activate(activator, ttl=None)
    flow.clock.now = T0 + 10_000
    activator.verify_installed()
    flow.backend.inner.store(b"\x00" * 64)
    flow.clock.now = T0 + 50

    request = activator.create_request(RequestKind.ACTIVATE)
    assert activator.status().state is OfflineState.PENDING
    verified = activator.import_bundle(flow.bundle_for(request))

    assert verified.trusted_now == T0 + 50
    assert activator.trusted_now() == T0 + 50
    assert flow.record().tombstones == ()


def test_only_an_activation_recovers_a_damaged_state() -> None:
    flow = Flow()
    flow.activate(flow.activator())
    flow.backend.inner.store(b"\x00" * 64)

    with pytest.raises(StateTampered):
        flow.activator().create_request(RequestKind.RENEW)


def test_a_backend_that_raises_an_os_error_is_a_backend_error() -> None:
    flow = Flow()
    flow.backend.fail_load = OSError("unplugged")

    with pytest.raises(StateBackendError) as caught:
        flow.activator().status()
    assert caught.value.code == "STATE_BACKEND_ERROR"


def test_a_backend_error_is_not_mistaken_for_tampering_when_activating() -> None:
    flow = Flow()
    flow.backend.fail_load = OSError("unplugged")

    with pytest.raises(StateBackendError):
        flow.activator().create_request(RequestKind.ACTIVATE)


def test_the_status_of_a_fresh_device_is_none() -> None:
    status = Flow().activator().status()

    assert status.state is OfflineState.NONE
    assert status.pending_kind is None
    assert status.expires_at is None
    assert status.receipt_outstanding is False


def test_an_installed_record_can_be_tracked_after_a_restart() -> None:
    flow = Flow()
    flow.activate(flow.activator())

    restarted = flow.activator()

    assert restarted.status().state is OfflineState.INSTALLED
    assert restarted.verify_installed().bundle.license_id == DEFAULT_LICENSE_ID


def test_the_installed_record_type_exposes_no_bundle_text_in_its_repr() -> None:
    record = Installed(
        bundle="SECRETBUNDLE", jti="j", iat=1, exp=None, license_id="l", machine_id="m"
    )

    assert "SECRETBUNDLE" not in repr(record)


def test_the_production_package_never_imports_the_test_signer() -> None:
    import subprocess
    import sys

    code = (
        "import sys, tamga, tamga.offline;"
        "assert 'tamga.testing' not in sys.modules, 'tamga.testing was imported'"
    )
    result = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, check=False
    )

    assert result.returncode == 0, result.stderr


def test_activator_accepts_a_real_class_not_a_copy_of_the_key() -> None:
    flow = Flow()
    activator = flow.activator()

    assert isinstance(activator, OfflineActivator)
    assert activator._cfg.license_key.reveal() == SECRET_KEY


# --- A21: a re-shown receipt is never stale ---------------------------------------------

WEEK = 7 * DAY


def test_a_receipt_older_than_a_week_is_re_minted_when_shown_again() -> None:
    flow = Flow()
    activator = flow.activator()
    _, installed = flow.activate(activator)
    first = activator.create_deactivation_receipt()

    flow.clock.now = T0 + WEEK + 1
    [shown] = activator.pending_receipts()

    assert shown.request.text != first.request.text
    assert shown.request.nonce != first.request.nonce
    assert shown.jti == installed.bundle.jti
    assert shown.license_id == installed.bundle.license_id
    assert shown.machine_id == installed.bundle.machine_id
    assert shown.created == T0 + WEEK + 1
    payload = decode_request(shown.request.text)
    assert payload["kind"] == "deactivate"
    assert payload["iat"] == T0 + WEEK + 1
    assert payload["license_id"] == installed.bundle.license_id
    assert payload["machine_id"] == installed.bundle.machine_id
    assert flow.record().receipts[0].text == shown.request.text


def test_a_receipt_exactly_a_week_old_is_shown_unchanged() -> None:
    flow = Flow()
    activator = flow.activator()
    flow.activate(activator)
    first = activator.create_deactivation_receipt()

    flow.clock.now = T0 + WEEK
    stores = flow.backend.stores
    [shown] = activator.pending_receipts()

    assert shown == first
    assert shown.created == T0
    assert flow.backend.stores == stores


def test_asking_for_the_receipt_again_with_nothing_installed_re_mints_a_stale_one() -> None:
    flow = Flow()
    activator = flow.activator()
    flow.activate(activator)
    first = activator.create_deactivation_receipt()

    flow.clock.now = T0 + WEEK + 5
    again = activator.create_deactivation_receipt()

    assert again.request.nonce != first.request.nonce
    assert decode_request(again.request.text)["iat"] == T0 + WEEK + 5
    assert activator.create_deactivation_receipt() == again


def test_only_the_stale_receipts_of_a_list_are_re_minted() -> None:
    flow = Flow()
    activator = flow.activator()
    flow.activate(activator)
    old = activator.create_deactivation_receipt()
    flow.clock.now = T0 + 6 * DAY
    flow.activate(activator, machine_id=OTHER_MACHINE_ID)
    fresh = activator.create_deactivation_receipt()

    flow.clock.now = T0 + WEEK + 1
    first, second = activator.pending_receipts()

    assert first != old
    assert second == fresh


def test_a_pending_activation_is_never_re_minted() -> None:
    flow = Flow()
    activator = flow.activator()
    request = activator.create_request(RequestKind.ACTIVATE)

    flow.clock.now = T0 + 20 * DAY

    assert activator.pending_request() == request
    assert activator.create_request(RequestKind.ACTIVATE) == request


def test_a_failed_re_mint_store_still_returns_the_re_minted_receipt() -> None:
    flow = Flow()
    activator = flow.activator()
    flow.activate(activator)
    first = activator.create_deactivation_receipt()
    flow.clock.now = T0 + WEEK + 1
    flow.backend.fail_store = OSError("read-only")

    [shown] = activator.pending_receipts()

    assert shown.request.text != first.request.text
    assert shown.created == T0 + WEEK + 1
    assert flow.record().receipts[0].text == first.request.text  # nothing was persisted


def test_a_receipt_is_re_minted_once_even_while_the_store_keeps_failing() -> None:
    flow = Flow()
    activator = flow.activator()
    flow.activate(activator)
    activator.create_deactivation_receipt()
    flow.clock.now = T0 + WEEK + 1
    flow.backend.fail_store = OSError("read-only")

    [one] = activator.pending_receipts()
    flow.clock.now += 5
    [two] = activator.pending_receipts()

    assert two.request.text == one.request.text
    assert two.created == one.created


def test_the_re_minted_receipt_is_persisted_as_soon_as_the_store_works_again() -> None:
    flow = Flow()
    activator = flow.activator()
    flow.activate(activator)
    activator.create_deactivation_receipt()
    flow.clock.now = T0 + WEEK + 1
    flow.backend.fail_store = OSError("read-only")
    [one] = activator.pending_receipts()
    flow.backend.fail_store = None

    [two] = activator.pending_receipts()

    assert two.request.text == one.request.text
    assert flow.record().receipts[0].text == one.request.text


def test_a_receipt_is_aged_and_re_minted_by_the_trusted_time_not_the_system_clock() -> None:
    flow = Flow()
    activator = flow.activator()
    flow.activate(activator)
    activator.create_deactivation_receipt()
    # The clock was once seen a week and a day ahead, then set back by days.
    flow.inject(replace(flow.record(), high_water=T0 + WEEK + DAY))
    flow.clock.now = T0 + 3 * DAY

    [shown] = activator.pending_receipts()

    assert shown.created == T0 + WEEK + DAY
    assert decode_request(shown.request.text)["iat"] == T0 + WEEK + DAY


# --- A23: a request from the future is not live -----------------------------------------


def test_a_request_made_while_the_clock_ran_ahead_does_not_block_later_imports() -> None:
    flow = Flow()
    activator = flow.activator()
    flow.clock.now = T0 + 1000
    ahead = activator.create_request(RequestKind.ACTIVATE)

    flow.clock.now = T0 + 600
    assert activator.status().state is OfflineState.NONE
    with pytest.raises(OfflineNoPendingRequest):
        activator.pending_request()
    with pytest.raises(OfflineNoPendingRequest):
        activator.import_bundle(flow.bundle_for(ahead, iat=T0 + 600))
    replacement = activator.create_request(RequestKind.ACTIVATE)

    assert replacement.nonce != ahead.nonce
    assert activator.import_bundle(flow.bundle_for(replacement)).bundle.iat == T0 + 600


def test_a_request_300_seconds_ahead_is_live_and_301_is_not() -> None:
    flow = Flow()
    activator = flow.activator()
    flow.clock.now = T0 + 300
    request = activator.create_request(RequestKind.ACTIVATE)

    flow.clock.now = T0
    assert activator.pending_request() == request
    flow.clock.now = T0 - 1
    with pytest.raises(OfflineNoPendingRequest):
        activator.pending_request()


# --- PSEC-1: the documented key-set constructor can mark a key retired ----------------------


def test_a_key_pinned_as_retired_through_the_public_constructor_is_refused_at_import() -> None:
    flow = Flow()
    new_key = MlDsaTestKey.generate()
    public = {"old": flow.key.signing_key().public_key, "new": new_key.signing_key().public_key}
    keys = SigningKeySet.from_public_keys([public["new"]], retired=[public["old"]])
    activator = flow.activator(trusted_keys=keys)
    request = activator.create_request(RequestKind.ACTIVATE)

    with pytest.raises(OfflineBundleInvalid):
        activator.import_bundle(flow.bundle_for(request))


def test_a_bundle_of_a_key_pinned_as_retired_still_verifies_once_installed() -> None:
    flow = Flow()
    activator = flow.activator()
    flow.activate(activator)
    new_key = MlDsaTestKey.generate()
    keys = SigningKeySet.from_public_keys(
        [new_key.signing_key().public_key], retired=[flow.key.signing_key().public_key]
    )

    assert flow.activator(trusted_keys=keys).verify_installed().bundle.kind is RequestKind.ACTIVATE


# --- PY-1: a renewal bundle with nothing to renew answers OFFLINE_NO_PENDING_REQUEST --------


def _renew_bundle(flow: Flow, activator: Any, *, iat: int | None = None) -> str:
    flow.activate(activator)
    flow.clock.now += 10
    return flow.bundle_for(activator.create_request(RequestKind.RENEW), iat=iat)


def test_a_renewal_bundle_imported_into_an_empty_state_is_no_pending_request() -> None:
    flow = Flow()
    bundle = _renew_bundle(flow, flow.activator())

    with pytest.raises(OfflineNoPendingRequest):
        Flow(key=flow.key, clock=flow.clock).activator().import_bundle(bundle)


def test_a_renewal_bundle_with_no_pending_request_is_not_outdated() -> None:
    flow = Flow()
    activator = flow.activator()
    bundle = _renew_bundle(flow, activator, iat=T0)
    activator.discard_pending()

    with pytest.raises(OfflineNoPendingRequest):
        activator.import_bundle(bundle)


def test_a_pending_renewal_with_nothing_installed_is_no_pending_request() -> None:
    flow = Flow()
    activator = flow.activator()
    bundle = _renew_bundle(flow, activator)
    record = flow.record()
    flow.inject(replace(record, installed=None))

    with pytest.raises(OfflineNoPendingRequest):
        activator.import_bundle(bundle)


def test_the_installed_bundle_is_stored_canonically_not_as_imported() -> None:
    import base64

    flow = Flow()
    activator = flow.activator()
    request = activator.create_request(RequestKind.ACTIVATE)
    original = flow.bundle_for(request)
    body = "".join(original.split("\n")[1:-1])
    envelope = json.loads(base64.b64decode(body))
    envelope["pad"] = "x" * 400_000  # unsigned: the signature covers ``enc`` only
    padded = original.split("\n")[0] + "\n"
    padded += base64.b64encode(json.dumps(envelope).encode()).decode() + "\n"
    padded += original.split("\n")[-1]

    activator.import_bundle(padded)

    stored = flow.record().installed
    assert stored is not None
    assert len(stored.bundle) < len(original) + 200
    assert '"pad"' not in base64.b64decode("".join(stored.bundle.split("\n")[1:-1])).decode()
    activator.verify_installed()


@pytest.mark.skipif(sys.platform == "win32", reason="needs symbolic links")
def test_activation_recovers_when_the_state_path_is_a_symbolic_link(tmp_path: Path) -> None:
    from tamga.offline import FileStateBackend, StateTampered

    flow = Flow()
    target = tmp_path / "elsewhere"
    target.write_bytes(b"outside")
    directory = tmp_path / "state"
    directory.mkdir()
    (directory / "offline-state-python-v1.bin").symlink_to(target)
    activator = flow.activator(state=FileStateBackend(directory))
    with pytest.raises(StateTampered):
        activator.status()

    activator.create_request(RequestKind.ACTIVATE)
    flow.activate(activator)

    assert activator.status().state is OfflineState.INSTALLED
    assert target.read_bytes() == b"outside"


# --- PY-8: a receipt names its bundle and does not share a file name with the others ---------


def test_the_deactivation_receipt_carries_the_jti_of_the_bundle_it_released() -> None:
    flow = Flow()
    activator = flow.activator()
    _, verified = flow.activate(activator)

    receipt = activator.create_deactivation_receipt()

    assert receipt.jti == verified.bundle.jti
    assert receipt.license_id == verified.bundle.license_id
    assert receipt.machine_id == verified.bundle.machine_id
    assert receipt.request.kind is RequestKind.DEACTIVATE
    assert receipt == activator.pending_receipts()[0]
    activator.clear_deactivation_receipt(receipt.jti)
    assert activator.pending_receipts() == []


def test_receipts_of_different_bundles_have_different_file_names() -> None:
    flow = Flow()
    activator = flow.activator()
    flow.activate(activator)
    first = activator.create_deactivation_receipt()
    flow.clock.now += 10
    flow.activate(activator, jti="second-bundle", machine_id=OTHER_MACHINE_ID)
    second = activator.create_deactivation_receipt()

    assert first.request.file_name != second.request.file_name
    assert first.request.file_name.startswith("tamga-deactivate-")
    assert first.request.file_name.endswith(".req")
    assert [r.request.file_name for r in activator.pending_receipts()] == [
        first.request.file_name,
        second.request.file_name,
    ]


def test_an_activation_request_keeps_the_documented_file_name() -> None:
    request = Flow().activator().create_request(RequestKind.ACTIVATE)

    assert request.file_name.startswith("tamga-activate-")
    assert request.file_name.count("-") == 2


# --- PY-9: the licence key is a Secret from the moment the config exists ---------------------


def test_the_config_holds_the_licence_key_as_a_secret_that_no_dump_can_show() -> None:
    import dataclasses

    from tamga.offline.config import Secret

    config = Flow().config()

    assert isinstance(config.license_key, Secret)
    assert SECRET_KEY not in repr(config)
    assert SECRET_KEY not in str(config.license_key)
    with pytest.raises(TypeError):
        pickle.dumps(config)
    with pytest.raises(TypeError):
        dataclasses.asdict(config)


def test_a_secret_licence_key_is_accepted_and_works() -> None:
    from tamga.offline.config import Secret

    flow = Flow()
    activator = flow.activator(license_key=Secret(SECRET_KEY))

    flow.activate(activator)

    assert activator.verify_installed().bundle.license_id


def test_an_empty_licence_key_is_still_refused() -> None:
    from tamga.offline.config import Secret

    for empty in ("", Secret("")):
        with pytest.raises(OfflineConfigError, match="license_key"):
            Flow().activator(license_key=empty)


# --- A37: a validly signed payload that is not for this configuration is OFFLINE_BUNDLE_INVALID


@pytest.mark.parametrize(
    "edit",
    [
        lambda p: p["data"]["attributes"].update(kind="teleport"),
        lambda p: p["data"]["attributes"].update(account_id=DEFAULT_LICENSE_ID),
        lambda p: p["data"]["attributes"].update(product_id=DEFAULT_LICENSE_ID),
    ],
    ids=["unknown_kind", "other_account", "other_product"],
)
def test_a_signed_payload_of_another_kind_account_or_product_is_the_bundle_invalid_code(
    edit: Any,
) -> None:
    flow = Flow()
    activator = flow.activator()
    request = activator.create_request(RequestKind.ACTIVATE)

    with pytest.raises(OfflineBundleInvalid) as caught:
        activator.import_bundle(edited_bundle(flow, request, edit))

    assert caught.value.code == "OFFLINE_BUNDLE_INVALID"
    assert activator.status().state is OfflineState.PENDING


# --- R2-PY-L2 / L5: a non-callable lock attribute, and Secret equality -----------------------


def test_a_backend_whose_lock_attribute_is_not_callable_is_treated_as_lockless() -> None:
    flow = Flow()

    class Odd:
        lock = "not a method"

        def load(self) -> bytes | None:
            return flow.backend.load()

        def store(self, data: bytes) -> None:
            flow.backend.inner.store(data)

    activator = flow.activator(state=Odd())

    flow.activate(activator)

    assert activator.verify_installed().bundle.jti


def test_secrets_compare_by_value_without_ever_showing_it() -> None:
    from tamga.offline.config import Secret

    assert Secret("a") == Secret("a")
    assert Secret("a") != Secret("b")
    assert Secret("a") != "a"
    assert hash(Secret("a")) == hash(Secret("a"))
    flow = Flow()
    assert flow.config() == flow.config()
    assert flow.config() != flow.config(license_key="OTHER-KEY-0000-1111")
