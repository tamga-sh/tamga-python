"""A27: every state write is a locked read-modify-write; no update is lost."""

from __future__ import annotations

import threading
from dataclasses import replace
from pathlib import Path

import pytest

from tamga.offline import (
    OfflineActivator,
    RequestKind,
    StateBackendError,
)
from tests.offline_flow import Flow


def _installed(flow: Flow) -> OfflineActivator:
    activator = flow.activator()
    flow.activate(activator)
    return activator


def test_a_deactivation_between_verify_and_its_write_back_survives_and_is_reported() -> None:
    from tamga.offline import OfflineBundleRevoked

    flow = Flow()
    activator = _installed(flow)
    jti = flow.record().installed.jti  # type: ignore[union-attr]
    other = flow.activator()
    flow.clock.now += 120  # past the 60 s spacing, so verify_installed writes the time mark
    flow.backend.after_load = lambda: other.create_deactivation_receipt()

    with pytest.raises(OfflineBundleRevoked):  # the call must not report a deactivated bundle
        activator.verify_installed()

    record = flow.record()
    assert jti in record.tombstones
    assert record.installed is None
    assert [r.jti for r in record.receipts] == [jti]


def test_a_bundle_renewed_while_verifying_is_verified_again_and_that_result_returned() -> None:
    flow = Flow()
    activator = _installed(flow)
    other = flow.activator()
    flow.clock.now += 120

    def renew_elsewhere() -> None:
        request = other.create_request(RequestKind.RENEW)
        other.import_bundle(flow.bundle_for(request, jti="renewed-bundle"))

    flow.backend.after_load = renew_elsewhere

    verified = activator.verify_installed()  # never STATE_MISSING for a valid newer bundle

    assert verified.bundle.jti == "renewed-bundle"
    assert flow.record().installed is not None
    assert flow.record().installed.jti == "renewed-bundle"  # type: ignore[union-attr]
    assert flow.record().high_water == flow.clock.now


def test_a_record_that_vanished_while_verifying_is_not_created_from_nothing() -> None:
    from tamga.offline import StateMissing

    flow = Flow()
    activator = _installed(flow)
    flow.clock.now += 120
    flow.backend.after_load = lambda: setattr(flow.backend.inner, "_data", None)
    stores = flow.backend.stores

    with pytest.raises(StateMissing):
        activator.verify_installed()

    assert flow.backend.stores == stores
    assert flow.backend.inner.load() is None


def test_verify_installed_only_raises_the_mark_on_the_fresh_record() -> None:
    flow = Flow()
    activator = _installed(flow)
    flow.clock.now += 120
    stored = flow.record()
    # Another process already moved the mark ahead of this caller's clock.
    flow.backend.after_load = lambda: flow.inject(replace(stored, high_water=flow.clock.now + 50))

    activator.verify_installed()

    assert flow.record().high_water == flow.clock.now + 50


def test_every_write_of_every_method_holds_the_backend_lock() -> None:
    flow = Flow()
    activator = flow.activator()
    activator.create_request(RequestKind.ACTIVATE)
    activator.discard_pending()
    flow.activate(activator)
    flow.clock.now += 120
    activator.verify_installed()
    activator.create_request(RequestKind.RENEW)
    activator.discard_pending()
    activator.create_deactivation_receipt()
    flow.clock.now += 8 * 24 * 3600
    receipt = activator.pending_receipts()[0]
    activator.clear_deactivation_receipt(receipt.jti)

    assert flow.backend.stores >= 8
    assert flow.backend.unlocked_stores == 0


def test_two_activators_asking_at_once_share_one_request() -> None:
    flow = Flow()
    first, second = flow.activator(), flow.activator()
    answers: list[str] = []

    def ask_second() -> None:
        thread = threading.Thread(
            target=lambda: answers.append(second.create_request(RequestKind.ACTIVATE).text)
        )
        thread.start()
        thread.join(0.3)  # blocked on the lock while the first still holds it
        threads.append(thread)

    threads: list[threading.Thread] = []
    flow.backend.after_load = ask_second
    answers.append(first.create_request(RequestKind.ACTIVATE).text)
    threads[0].join(5)

    assert len(answers) == 2
    assert answers[0] == answers[1]


def test_many_threads_on_one_activator_agree_on_one_pending_request() -> None:
    flow = Flow()
    activator = flow.activator()
    texts: list[str] = []

    def ask() -> None:
        texts.append(activator.create_request(RequestKind.ACTIVATE).text)

    threads = [threading.Thread(target=ask) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(10)

    assert len(texts) == 8
    assert len(set(texts)) == 1


def test_a_lock_that_cannot_be_taken_is_a_backend_error() -> None:
    flow = Flow()

    class Broken:
        def __init__(self) -> None:
            self.inner = flow.backend

        def lock(self) -> None:
            raise StateBackendError("no lock")

        def load(self) -> bytes | None:
            return self.inner.load()

        def store(self, data: bytes) -> None:
            self.inner.store(data)

    activator = flow.activator(state=Broken())

    with pytest.raises(StateBackendError):
        activator.create_request(RequestKind.ACTIVATE)


# --- A26: a revoked bundle never verifies, however it came back ------------------------------


def _restored_after_deactivation(flow: Flow) -> OfflineActivator:
    activator = _installed(flow)
    installed = flow.record().installed
    activator.create_deactivation_receipt()
    flow.inject(replace(flow.record(), installed=installed))  # a lost update brings it back
    return activator


def test_verify_installed_refuses_a_bundle_whose_id_is_tombstoned() -> None:
    from tamga.offline import OfflineBundleRevoked

    activator = _restored_after_deactivation(Flow())

    with pytest.raises(OfflineBundleRevoked):
        activator.verify_installed()


def test_status_refuses_a_bundle_whose_id_is_tombstoned() -> None:
    from tamga.offline import OfflineBundleRevoked

    activator = _restored_after_deactivation(Flow())

    with pytest.raises(OfflineBundleRevoked):
        activator.status()


def test_a_revoked_bundle_does_not_block_a_fresh_activation() -> None:
    flow = Flow()
    activator = _restored_after_deactivation(flow)

    _, verified = flow.activate(activator)

    assert flow.record().installed is not None
    assert verified.bundle.jti not in flow.record().tombstones
    assert activator.verify_installed().bundle.jti == verified.bundle.jti


# --- A28: a receipt made while the clock ran ahead is re-minted ------------------------------


def _with_receipt_created_at(flow: Flow, created: int) -> OfflineActivator:
    activator = _installed(flow)
    activator.create_deactivation_receipt()
    record = flow.record()
    flow.inject(replace(record, receipts=(replace(record.receipts[0], created=created),)))
    return activator


def test_a_receipt_dated_far_in_the_future_is_re_minted_with_the_current_time() -> None:
    from tamga.offline.state import PENDING_FUTURE_SKEW_SECONDS as limit  # noqa: N811

    flow = Flow()
    activator = _with_receipt_created_at(flow, flow.clock.now + limit + 1)
    before = flow.record().receipts[0]

    (shown,) = activator.pending_receipts()

    after = flow.record().receipts[0]
    assert shown.created == flow.clock.now
    assert after.created == flow.clock.now
    assert after.jti == before.jti
    assert after.nonce != before.nonce
    assert after.text != before.text


def test_a_receipt_only_slightly_ahead_is_kept() -> None:
    flow = Flow()
    activator = _with_receipt_created_at(flow, flow.clock.now + 300)
    before = flow.record().receipts[0]

    activator.pending_receipts()

    assert flow.record().receipts[0] == before


def test_a_backend_without_a_lock_still_works_for_one_activator() -> None:
    flow = Flow()

    class Bare:
        def load(self) -> bytes | None:
            return flow.backend.load()

        def store(self, data: bytes) -> None:
            flow.backend.inner.store(data)

    activator = flow.activator(state=Bare())

    flow.activate(activator)

    assert activator.verify_installed().bundle.jti


def test_an_oserror_from_the_lock_is_a_backend_error() -> None:
    flow = Flow()

    class Failing:
        def lock(self) -> None:
            raise OSError(5, "I/O error")

        def load(self) -> bytes | None:
            return None

        def store(self, data: bytes) -> None:
            raise AssertionError("nothing may be written without the lock")

    with pytest.raises(StateBackendError, match="lock"):
        flow.activator(state=Failing()).create_request(RequestKind.ACTIVATE)


# --- A35: a call that changes nothing never creates the state directory -----------------------


def test_calls_that_change_nothing_leave_a_missing_state_directory_missing(
    tmp_path: Path,
) -> None:
    from tamga.offline import FileStateBackend

    directory = tmp_path / "never-created"
    flow = Flow()
    activator = flow.activator(state=FileStateBackend(directory))

    activator.status()
    activator.discard_pending()
    activator.clear_deactivation_receipt("none")
    assert activator.pending_receipts() == []
    with pytest.raises(Exception, match="pending"):
        activator.pending_request()

    assert not directory.exists()


def test_a_writing_call_creates_the_directory_and_the_lock_file(tmp_path: Path) -> None:
    from tamga.offline import FileStateBackend

    directory = tmp_path / "state"
    activator = Flow().activator(state=FileStateBackend(directory))

    activator.create_request(RequestKind.ACTIVATE)

    assert sorted(p.name for p in directory.iterdir()) == [
        "offline-state-python-v1.bin",
        "offline-state.lock",
    ]


# --- R2: what a concurrent replacement may turn out to be ------------------------------------


def _swap_installed_during_verify(flow: Flow, **changes: object) -> OfflineActivator:
    activator = _installed(flow)
    stored = flow.record()
    assert stored.installed is not None
    flow.clock.now += 120
    replacement = replace(stored.installed, **changes)
    tombstones = stored.tombstones
    if changes.get("jti") == "revoked-replacement":
        tombstones = (*tombstones, "revoked-replacement")
    flow.backend.after_load = lambda: flow.inject(
        replace(stored, installed=replacement, tombstones=tombstones)
    )
    return activator


def test_a_replacement_whose_id_is_tombstoned_is_revoked_not_missing() -> None:
    from tamga.offline import OfflineBundleRevoked

    flow = Flow()
    activator = _swap_installed_during_verify(flow, jti="revoked-replacement")

    with pytest.raises(OfflineBundleRevoked):
        activator.verify_installed()


def test_a_replacement_that_does_not_verify_reports_that_failure_once() -> None:
    from tamga.offline import OfflineBundleInvalid

    flow = Flow()
    activator = _swap_installed_during_verify(flow, jti="garbage", bundle="not a bundle")
    stores = flow.backend.stores

    with pytest.raises(OfflineBundleInvalid):
        activator.verify_installed()

    assert flow.backend.stores == stores  # a refused verification writes nothing


# --- R2-PSEC-2: a lock that cannot be had never hides a re-minted receipt --------------------


def _stale_receipt_flow() -> tuple[Flow, OfflineActivator]:
    flow = Flow()
    activator = _installed(flow)
    activator.create_deactivation_receipt()
    flow.clock.now += 8 * 24 * 3600
    flow.backend.fail_lock = StateBackendError("timed out waiting for the offline state lock")
    return flow, activator


def test_pending_receipts_still_lists_the_re_minted_receipt_when_the_lock_fails() -> None:
    flow, activator = _stale_receipt_flow()
    stored = flow.record().receipts[0]

    [shown] = activator.pending_receipts()

    assert shown.created == flow.clock.now
    assert shown.request.text != stored.text
    assert flow.record().receipts[0] == stored  # nothing could be persisted


def test_create_deactivation_receipt_returns_the_re_minted_receipt_when_the_lock_fails() -> None:
    flow, activator = _stale_receipt_flow()

    receipt = activator.create_deactivation_receipt()

    assert receipt.created == flow.clock.now


def test_the_re_minted_receipt_is_the_same_on_the_next_call_and_persists_with_the_lock() -> None:
    flow, activator = _stale_receipt_flow()
    [one] = activator.pending_receipts()
    flow.backend.fail_lock = None

    [two] = activator.pending_receipts()

    assert two == one
    assert flow.record().receipts[0].text == one.request.text


# --- R2-PSEC-5: a call that cannot write never takes the lock --------------------------------


def _locks_of(call: object, flow: Flow) -> int:
    before = flow.backend.lock_calls
    with pytest.raises(Exception):  # noqa: B017 - every one of these calls is refused
        call()  # type: ignore[operator]
    return flow.backend.lock_calls - before


def test_refused_calls_take_no_lock() -> None:
    flow = Flow()
    activator = flow.activator()

    assert _locks_of(lambda: activator.create_request(RequestKind.RENEW), flow) == 0
    assert _locks_of(activator.create_deactivation_receipt, flow) == 0
    request = activator.create_request(RequestKind.ACTIVATE)
    bundle = flow.bundle_for(request)
    activator.discard_pending()
    assert _locks_of(lambda: activator.import_bundle(bundle), flow) == 0  # no pending request
    other_request = activator.create_request(RequestKind.ACTIVATE)
    locks = flow.backend.lock_calls
    assert activator.create_request(RequestKind.ACTIVATE) == other_request
    assert flow.backend.lock_calls == locks  # the idempotent answer writes nothing


def test_an_installed_device_refuses_activation_without_the_lock() -> None:
    flow = Flow()
    activator = _installed(flow)

    assert _locks_of(lambda: activator.create_request(RequestKind.ACTIVATE), flow) == 0


def test_a_refused_call_leaves_a_missing_state_directory_missing(tmp_path: Path) -> None:
    from tamga.offline import FileStateBackend

    directory = tmp_path / "never-created"
    activator = Flow().activator(state=FileStateBackend(directory))

    for call in (
        lambda: activator.create_request(RequestKind.RENEW),
        activator.create_deactivation_receipt,
    ):
        with pytest.raises(Exception):  # noqa: B017
            call()

    assert not directory.exists()


# --- what a call finds when it re-reads the record under the lock ---------------------------


def test_a_receipt_re_minted_by_someone_else_meanwhile_is_not_re_minted_again() -> None:
    flow = Flow()
    activator = _installed(flow)
    other = flow.activator()
    activator.create_deactivation_receipt()
    flow.clock.now += 8 * 24 * 3600
    flow.backend.after_load = lambda: other.pending_receipts()
    stores = flow.backend.stores

    [shown] = activator.pending_receipts()

    assert flow.backend.stores == stores + 1  # one re-mint, by the other activator
    assert shown == other.pending_receipts()[0]


def test_a_record_damaged_between_the_peek_and_the_lock_is_still_tampering_for_a_renewal() -> None:
    from tamga.offline import StateTampered

    flow = Flow()
    activator = _installed(flow)
    flow.backend.after_load = lambda: flow.backend.inner.store(b"damaged")
    # the peek reads the good record and finds no pending renewal; the locked re-read is damaged

    with pytest.raises(StateTampered):
        activator.create_request(RequestKind.RENEW)


def test_an_activation_refused_when_a_bundle_was_installed_meanwhile() -> None:
    from tamga.offline import OfflineAlreadyInstalled

    flow = Flow()
    activator = flow.activator()
    other = flow.activator()
    flow.backend.after_load = lambda: flow.activate(other)

    with pytest.raises(OfflineAlreadyInstalled):
        activator.create_request(RequestKind.ACTIVATE)


def test_a_renewal_refused_when_the_bundle_was_removed_meanwhile() -> None:
    from tamga.offline import StateMissing

    flow = Flow()
    activator = _installed(flow)
    other = flow.activator()
    flow.backend.after_load = lambda: other.create_deactivation_receipt()

    with pytest.raises(StateMissing):
        activator.create_request(RequestKind.RENEW)


def test_a_deactivation_that_finds_the_bundle_already_gone_returns_the_existing_receipt() -> None:
    flow = Flow()
    activator = _installed(flow)
    other = flow.activator()
    made: list[object] = []
    flow.backend.after_load = lambda: made.append(other.create_deactivation_receipt())

    receipt = activator.create_deactivation_receipt()

    assert receipt == made[0]
    assert len(flow.record().receipts) == 1


# --- A36c: a path that holds the lock never takes it again ------------------------------------


class _HookedFileBackend:
    """A real file backend (a second ``flock`` on a new descriptor would block) with a hook."""

    def __init__(self, directory: Path) -> None:
        from tamga.offline import FileStateBackend

        self.inner = FileStateBackend(directory)
        self.inner._lock_timeout = 5.0
        self.after_load: object = None

    def lock(self):  # type: ignore[no-untyped-def]
        return self.inner.lock()

    def load(self) -> bytes | None:
        data = self.inner.load()
        hook, self.after_load = self.after_load, None
        if callable(hook):
            hook()
        return data

    def store(self, data: bytes) -> None:
        self.inner.store(data)


def _returns_within_two_seconds(call: object) -> object:
    outcome: list[object] = []

    def run() -> None:
        try:
            outcome.append(call())  # type: ignore[operator]
        except BaseException as exc:
            outcome.append(exc)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(2)
    assert not thread.is_alive(), "the call is stuck waiting for a lock its own path holds"
    assert not isinstance(outcome[0], BaseException), outcome[0]
    return outcome[0]


def _stale_receipt_with_a_second_seat(
    tmp_path: Path,
) -> tuple[Flow, OfflineActivator, OfflineActivator, _HookedFileBackend]:
    flow = Flow()
    backend = _HookedFileBackend(tmp_path / "state")
    first = flow.activator(state=backend)
    second = flow.activator(state=_HookedFileBackend(tmp_path / "state"))
    flow.activate(first)
    first.create_deactivation_receipt()
    flow.clock.now += 8 * 24 * 3600  # the stored receipt is now older than a week
    flow.activate(first, jti="second-seat", machine_id="018f2f3a-0000-7000-8000-0000000000e2")
    return flow, first, second, backend


def test_create_deactivation_receipt_does_not_wait_on_its_own_lock(tmp_path: Path) -> None:
    flow, first, second, backend = _stale_receipt_with_a_second_seat(tmp_path)
    backend.after_load = second.create_deactivation_receipt  # a concurrent hand-back

    receipt = _returns_within_two_seconds(first.create_deactivation_receipt)

    assert receipt.created == flow.clock.now  # type: ignore[attr-defined]


def test_pending_receipts_does_not_wait_on_its_own_lock(tmp_path: Path) -> None:
    flow, first, second, backend = _stale_receipt_with_a_second_seat(tmp_path)
    second.create_deactivation_receipt()
    backend.after_load = None

    receipts = _returns_within_two_seconds(first.pending_receipts)

    assert len(receipts) == 2  # type: ignore[arg-type]
    assert all(r.created == flow.clock.now for r in receipts)  # type: ignore[attr-defined,union-attr]
