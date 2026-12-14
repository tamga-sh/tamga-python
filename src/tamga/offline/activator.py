"""The offline (air-gapped) activation flow of one (account, product) on one machine."""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import threading
from collections.abc import Iterator
from dataclasses import dataclass, replace
from enum import Enum

from cryptography.exceptions import InvalidSignature, InvalidTag

from tamga.checkout.errors import FileNotYetValid, LicenseMismatch
from tamga.checkout.errors import FingerprintMismatch as _FingerprintMismatch
from tamga.checkout.license_file import VerifiedLicenseFile
from tamga.checkout.machine_file import VerifiedMachineFile
from tamga.checkout.pair import verify_license_and_machine
from tamga.offline.bundle import BundleInfo, OpenedBundle, open_bundle
from tamga.offline.config import OfflineConfig, ResolvedConfig, resolve_config
from tamga.offline.errors import (
    ClockRollback,
    OfflineAlreadyInstalled,
    OfflineBundleInvalid,
    OfflineBundleOutdated,
    OfflineBundleRevoked,
    OfflineConfigError,
    OfflineNonceMismatch,
    OfflineNoPendingRequest,
    OfflineReceiptLimit,
    StateBackendError,
    StateMissing,
    StateTampered,
)
from tamga.offline.file_backend import FileStateBackend, default_state_dir
from tamga.offline.request import (
    MachineInfo,
    OfflineRequest,
    RequestFields,
    RequestKind,
    encode_request,
    new_nonce,
    wrap_request,
)
from tamga.offline.state import (
    MAX_RECEIPTS,
    PENDING_FUTURE_SKEW_SECONDS,
    PENDING_IAT_SKEW_SECONDS,
    PENDING_MAX_AGE_SECONDS,
    RECEIPT_MAX_AGE_SECONDS,
    Installed,
    Pending,
    Receipt,
    Sealer,
    StateBackend,
    StateRecord,
)

BUNDLE_ISSUED_SKEW_SECONDS = 60
"""How far ahead of the trusted time a bundle's ``iat`` may lie."""
HIGH_WATER_PERSIST_SECONDS = 60
"""The writes ``verify_installed`` makes to raise the stored time mark are spaced this far."""


class OfflineState(str, Enum):
    """Where this machine is in the offline flow."""

    NONE = "none"
    """Nothing has been requested or installed."""
    PENDING = "pending"
    """A request waits for its bundle and nothing is installed."""
    INSTALLED = "installed"
    """A bundle is installed (a renewal may also be pending)."""
    TOMBSTONED = "tombstoned"
    """The installed bundle was deactivated here; its receipt must reach the server."""

    def __str__(self) -> str:
        """Return the spelling."""
        return self.value


@dataclass(frozen=True)
class OfflineStatus:
    """The result of :meth:`OfflineActivator.status`.

    Attributes:
        state: Where the flow is.
        pending_kind: The kind of the waiting request, or ``None``.
        expires_at: The installed bundle's expiry in Unix seconds, ``None`` when it has none
            or nothing is installed.
        receipt_outstanding: A deactivation receipt has not been cleared yet
            (:meth:`OfflineActivator.pending_receipts` shows them again).
    """

    state: OfflineState
    pending_kind: RequestKind | None
    expires_at: int | None
    receipt_outstanding: bool


@dataclass(frozen=True)
class OfflineReceipt:
    """One deactivation receipt that has not been delivered yet.

    Attributes:
        request: The receipt to carry to the offline activation page. Its ``file_name`` ends
            in a digest of ``jti``, so two receipts never overwrite each other on disk.
        jti: The id of the bundle the receipt released; it keys
            :meth:`OfflineActivator.clear_deactivation_receipt`.
        license_id: The licence the released bundle was for.
        machine_id: The machine the released bundle was for.
        created: When this receipt was made (Unix seconds). A receipt older than 7 days is
            re-minted with a fresh nonce and time when shown again, so it is never stale.
    """

    request: OfflineRequest
    jti: str
    license_id: str
    machine_id: str
    created: int


@dataclass(frozen=True)
class VerifiedOffline:
    """An installed offline activation that passed every check.

    Attributes:
        license: The verified licence file.
        machine: The verified machine file.
        bundle: What the bundle says about itself.
        trusted_now: The time the files were verified at, Unix seconds.
    """

    license: VerifiedLicenseFile
    machine: VerifiedMachineFile
    bundle: BundleInfo
    trusted_now: int


def _same(left: str, right: str) -> bool:
    """Constant-time equality of two texts."""
    return hmac.compare_digest(
        left.encode("utf-8", "surrogatepass"), right.encode("utf-8", "surrogatepass")
    )


def _live_pending(record: StateRecord, now: int, trusted_now: int | None = None) -> Pending | None:
    """The pending request, unless it expired (30 days) or comes from the future.

    A request created more than 300 s after the trusted time was made while the clock ran
    ahead: it must not block every later import with a nonce mismatch.
    """
    pending = record.pending
    if pending is None or now - pending.created > PENDING_MAX_AGE_SECONDS:
        return None
    reference = now if trusted_now is None else trusted_now
    if pending.created - reference > PENDING_FUTURE_SKEW_SECONDS:
        return None
    return pending


class OfflineActivator:
    """Runs the offline activation flow of one (account, product) on one machine.

    It does no networking: it builds a request for the customer to carry to the offline
    activation page, imports the signed bundle that comes back, and re-verifies it at every
    start against a trusted time that cannot be moved backwards by changing the system clock.

    Safe for concurrent use from several threads, several activators and several processes
    that share one state backend: every write is a read-modify-write under the backend's
    exclusive lock (see :class:`~tamga.offline.state.StateBackend`), so no update is lost. A
    custom backend without a ``lock()`` is only safe for one activator.

    Residual risk: whoever holds the licence key and the fingerprint can forge the sealed
    state; the real bounds are the server's ``offline_ttl`` and its seat limits.

    ``verify_installed`` checks three ML-DSA-87 signatures (the bundle's and the two files')
    and opens three AES-GCM blobs (the state record and the two files) on every call: a few
    ms, hardware-dependent. Cache its result yourself if you call it in a hot path.

    ``repr`` and ``str`` never show the licence key or the fingerprint.
    """

    def __init__(self, config: OfflineConfig) -> None:
        """Validate ``config`` and build the activator.

        Raises:
            OfflineConfigError: If the configuration is unusable.
        """
        self._cfg: ResolvedConfig = resolve_config(config)
        self._lock = threading.RLock()
        self._holding = False
        self._memo_hw = 0
        self._reminted: dict[str, Receipt] = {}
        self._sealer = Sealer(
            self._cfg.license_key.reveal(),
            self._cfg.account_id,
            self._cfg.product_id,
            self._cfg.fingerprint,
        )
        self._state: StateBackend = (
            self._cfg.state
            if self._cfg.state is not None
            else FileStateBackend(default_state_dir(self._cfg.account_id, self._cfg.product_id))
        )
        self._sdk = _sdk_id()

    def __repr__(self) -> str:
        """The account and product only."""
        return (
            f"OfflineActivator(account_id={self._cfg.account_id!r}, "
            f"product_id={self._cfg.product_id!r})"
        )

    # -- state access -----------------------------------------------------------------

    @contextlib.contextmanager
    def _exclusive(self) -> Iterator[None]:
        """This activator's mutex plus the backend's lock, held across a read-modify-write."""
        with self._lock:
            lock = getattr(self._state, "lock", None)
            if self._holding or not callable(lock):
                yield
                return
            try:
                guard = lock()
                guard.__enter__()
            except OSError as exc:
                raise StateBackendError("could not lock the offline state") from exc
            self._holding = True
            try:
                yield
            finally:
                self._holding = False
                guard.__exit__(None, None, None)

    def _load(self) -> StateRecord:
        try:
            blob = self._state.load()
        except OSError as exc:
            raise StateBackendError("could not read the offline state") from exc
        if blob is None:
            return StateRecord()
        return self._sealer.open(blob)

    @staticmethod
    def _refuse_revoked(record: StateRecord) -> None:
        """A bundle whose id is on the tombstone list is gone, whatever restored it (A26)."""
        if record.installed is not None and record.installed.jti in record.tombstones:
            raise OfflineBundleRevoked

    @staticmethod
    def _without_revoked(record: StateRecord) -> StateRecord:
        """The record with a revoked installed bundle treated as absent, for the writers."""
        if record.installed is not None and record.installed.jti in record.tombstones:
            return replace(record, installed=None)
        return record

    def _save(self, record: StateRecord, *, reset_mark: bool = False) -> StateRecord:
        """Store ``record``. The time mark only rises, except on ``reset_mark`` (an import)."""
        written = replace(record, writes=record.writes + 1)
        if not reset_mark:
            written = replace(written, high_water=max(written.high_water, self._memo_hw))
        blob = self._sealer.seal(written)
        try:
            self._state.store(blob)
        except OSError as exc:
            raise StateBackendError("could not write the offline state") from exc
        self._memo_hw = written.high_water if reset_mark else max(self._memo_hw, written.high_water)
        return written

    def _trusted_now(self, record: StateRecord, system_now: int) -> int:
        """``max(system time, high-water mark)``; the single clock read is the caller's."""
        high_water = max(record.high_water, self._memo_hw)
        if system_now + self._cfg.tolerance < high_water:
            raise ClockRollback(system_now, high_water)
        return max(system_now, high_water)

    def _seen_now(self, record: StateRecord, system_now: int) -> int:
        """The later of the clock and the highest time seen, without the rollback refusal."""
        return max(system_now, record.high_water, self._memo_hw)

    def trusted_now(self) -> int:
        """The time offline verification trusts, in Unix seconds.

        The later of the system clock and the highest time this machine has seen.

        Raises:
            ClockRollback: If the system clock is set back by more than the tolerance.
        """
        with self._lock:
            record = self._load()
            return self._trusted_now(record, self._cfg.clock())

    # -- status and pending -----------------------------------------------------------

    def status(self) -> OfflineStatus:
        """Report the offline state without verifying anything.

        Call it at start-up instead of creating a new request: a request already waiting is
        shown again by :meth:`pending_request`.

        Raises:
            StateTampered: If the record is damaged.
        """
        with self._lock:
            record = self._load()
            self._refuse_revoked(record)
            system_now = self._cfg.clock()
            pending = _live_pending(record, system_now, self._seen_now(record, system_now))
            if record.installed is not None:
                state = OfflineState.INSTALLED
            elif pending is not None:
                state = OfflineState.PENDING
            elif record.receipts or record.tombstones:
                state = OfflineState.TOMBSTONED
            else:
                state = OfflineState.NONE
            installed = record.installed
            return OfflineStatus(
                state=state,
                pending_kind=None if pending is None else pending.kind,
                expires_at=None if installed is None else installed.exp,
                receipt_outstanding=bool(record.receipts),
            )

    def pending_request(self) -> OfflineRequest:
        """The waiting activation or renewal request, exactly as it was created.

        Same text, same nonce, so a restart between creating the request and importing the
        answer loses nothing. A request waits 30 days, the server's own freshness window.

        Raises:
            OfflineNoPendingRequest: If none is waiting or the last one expired.
        """
        with self._lock:
            record = self._load()
            system_now = self._cfg.clock()
            pending = _live_pending(record, system_now, self._seen_now(record, system_now))
            if pending is None:
                raise OfflineNoPendingRequest
            return self._show_again(pending.kind, pending.text, pending.nonce)

    def discard_pending(self) -> None:
        """Drop the waiting request so that the next :meth:`create_request` makes a new one."""
        with self._lock:
            if self._load().pending is None:
                return  # nothing to change: no lock, and no state directory created
            with self._exclusive():
                record = self._load()
                if record.pending is not None:
                    self._save(replace(record, pending=None))

    def pending_receipts(self) -> list[OfflineReceipt]:
        """Every deactivation receipt still waiting to be delivered, oldest first.

        A receipt older than 7 days, or dated more than 5 minutes ahead of the trusted time,
        is re-minted first (fresh nonce and time, same bundle id, licence and machine) and the
        record is replaced, because the server refuses a request older than 30 days: a receipt
        must never be shown stale.
        """
        with self._lock:
            record = self._refreshed(self._load())
            return [self._receipt_view(r) for r in record.receipts]

    def _refreshed(self, record: StateRecord) -> StateRecord:
        """``record`` with its stale receipts re-minted; the lock is taken only if one is.

        If the lock or the store is unavailable the re-minted receipts are still returned (in
        memory), never an error: a receipt must stay deliverable (A36).
        """
        if not self._stale_receipts(record):
            return record
        try:
            with self._exclusive():
                return self._refresh_receipts(self._load())
        except StateBackendError:
            return self._refresh_receipts(record, persist=False)

    def _receipt_view(self, receipt: Receipt) -> OfflineReceipt:
        request = self._show_again(RequestKind.DEACTIVATE, receipt.text, receipt.nonce)
        # The default name is per fingerprint, so two receipts would overwrite each other on
        # disk: tell them apart by a digest of the bundle id they release.
        tag = hashlib.sha256(receipt.jti.encode("utf-8", "surrogatepass")).hexdigest()[:8]
        stem = request.file_name.removesuffix(".req")
        return OfflineReceipt(
            request=replace(request, file_name=f"{stem}-{tag}.req"),
            jti=receipt.jti,
            license_id=receipt.license_id,
            machine_id=receipt.machine_id,
            created=receipt.created,
        )

    def _stale_receipts(self, record: StateRecord) -> bool:
        trusted = self._seen_now(record, self._cfg.clock())
        return any(self._receipt_is_stale(r, trusted) for r in record.receipts)

    @staticmethod
    def _receipt_is_stale(receipt: Receipt, trusted: int) -> bool:
        return (
            trusted - receipt.created > RECEIPT_MAX_AGE_SECONDS
            or receipt.created - trusted > PENDING_FUTURE_SKEW_SECONDS
        )

    def _refresh_receipts(self, record: StateRecord, *, persist: bool = True) -> StateRecord:
        """Re-mint every receipt that is too old or dated ahead, at the trusted time (A36).

        Older than a week would near the server's 30-day window; dated more than 300 s ahead
        of the trusted time was made while the clock ran fast and would be refused as not yet
        valid (A21, A28). A re-minted receipt is remembered in memory until it is persisted,
        so a store that keeps failing neither hides the receipt nor re-mints it on every call.
        """
        trusted = self._seen_now(record, self._cfg.clock())
        if not any(self._receipt_is_stale(r, trusted) for r in record.receipts):
            return record
        renewed = []
        for receipt in record.receipts:
            if not self._receipt_is_stale(receipt, trusted):
                renewed.append(receipt)
                continue
            remembered = self._reminted.get(receipt.jti)
            if remembered is not None and not self._receipt_is_stale(remembered, trusted):
                renewed.append(remembered)
                continue
            fields = self._fields(
                RequestKind.DEACTIVATE,
                receipt.license_id,
                receipt.machine_id,
                MachineInfo(),
                trusted,
            )
            request = encode_request(fields, self._cfg.page_base_url)
            fresh = replace(
                receipt,
                nonce=request.nonce,
                digest=request.digest,
                text=request.text,
                created=trusted,
            )
            self._reminted[receipt.jti] = fresh
            renewed.append(fresh)
        updated = replace(record, receipts=tuple(renewed))
        if not persist:
            return updated
        try:
            saved = self._save(updated)
        except StateBackendError:
            return updated  # the receipt is still shown; the next call tries to persist it
        self._reminted.clear()
        return saved

    def clear_deactivation_receipt(self, jti: str) -> None:
        """Forget the receipt of the bundle with this ``jti``.

        Call it once that receipt has reached the server. Does nothing when there is no such
        receipt.
        """
        with self._lock:
            if not any(r.jti == jti for r in self._load().receipts):
                return  # nothing to change: no lock, and no state directory created
            with self._exclusive():
                record = self._load()
                self._reminted.pop(jti, None)
                kept = tuple(r for r in record.receipts if r.jti != jti)
                if len(kept) != len(record.receipts):
                    self._save(replace(record, receipts=kept))

    def _show_again(self, kind: RequestKind, text: str, nonce: str) -> OfflineRequest:
        return wrap_request(
            kind, text, nonce, self._cfg.account_id, self._cfg.fingerprint, self._cfg.page_base_url
        )

    # -- requests ---------------------------------------------------------------------

    def _fields(
        self,
        kind: RequestKind,
        license_id: str | None,
        machine_id: str | None,
        machine: MachineInfo,
        now: int,
    ) -> RequestFields:
        return RequestFields(
            kind=kind,
            account_id=self._cfg.account_id,
            product_id=self._cfg.product_id,
            license_id=license_id,
            machine_id=machine_id,
            fingerprint=self._cfg.fingerprint,
            scheme=self._cfg.scheme,
            source=self._cfg.source,
            machine=machine,
            nonce=new_nonce(),
            iat=now,
            sdk=self._sdk,
        )

    def create_request(
        self, kind: RequestKind, machine: MachineInfo | None = None
    ) -> OfflineRequest:
        """Build an activation or renewal request and record it as the pending one.

        Idempotent: while a request of the same kind is already pending, that same request
        is returned (``machine`` is not consulted again), so a caller that restarts does not
        strand the bundle the customer is about to bring back; :meth:`discard_pending` drops
        one explicitly. A renewal needs an installed bundle (:class:`StateMissing`
        otherwise) and an activation is refused while one is installed
        (:class:`OfflineAlreadyInstalled`): renew it or deactivate it first, so a seat is
        never silently stranded. Deactivation has its own call,
        :meth:`create_deactivation_receipt`. Outstanding deactivation receipts are never
        touched.

        Activation can start from a damaged state record (:class:`StateTampered`): that is
        the recovery path. It starts from an empty record, exactly as if the file had been
        deleted: the time mark (also the in-process one), the revoked-bundle list and every
        outstanding receipt are gone (a lost receipt means the vendor frees that seat in the
        console). The server's own ``offline_ttl`` and seat limits bound the rollback this
        allows, and it adopts the same machine instead of using a second seat.

        Raises:
            OfflineConfigError: For a ``deactivate`` kind.
            OfflineAlreadyInstalled: Activation while a bundle is installed.
            StateMissing: Renewal with nothing installed.
            StateTampered: A damaged record (renewal only; activation recovers).
            InvalidOfflineRequest: If the request would not be accepted by the server
                (``OFFLINE_CONFIG_INVALID``).
            OfflineRequestTooLarge: If the built request is over 1536 bytes
                (``OFFLINE_REQUEST_TOO_LARGE``, an :class:`InvalidOfflineRequest`).
        """
        if kind not in (RequestKind.ACTIVATE, RequestKind.RENEW):
            raise OfflineConfigError(
                "create_request builds activate and renew requests; "
                "use create_deactivation_receipt for deactivate"
            )
        with self._lock:
            answer = self._request_without_writing(kind)
            if answer is not None:
                return answer
            return self._write_request(kind, machine)

    def _request_without_writing(self, kind: RequestKind) -> OfflineRequest | None:
        """Answer or refuse a request call that needs no write, without taking the lock.

        A refused call (an activation while installed, a renewal with nothing installed) and
        the idempotent answer to a pending request must not create the state directory or its
        lock file. ``None`` means a write is needed.
        """
        try:
            record = self._load()
        except StateTampered:
            if kind is not RequestKind.ACTIVATE:
                raise
            return None  # recovery rewrites the record
        record = self._without_revoked(record)
        if kind is RequestKind.ACTIVATE and record.installed is not None:
            raise OfflineAlreadyInstalled
        if kind is RequestKind.RENEW and record.installed is None:
            raise StateMissing("a renewal needs an installed bundle")
        now = self._cfg.clock()
        pending = _live_pending(record, now, self._seen_now(record, now))
        if pending is not None and pending.kind is kind:
            return self._show_again(kind, pending.text, pending.nonce)
        return None

    def _write_request(self, kind: RequestKind, machine: MachineInfo | None) -> OfflineRequest:
        with self._exclusive():
            try:
                record = self._load()
            except StateTampered:
                if kind is not RequestKind.ACTIVATE:
                    raise
                record = StateRecord()
                self._memo_hw = 0
            record = self._without_revoked(record)
            if kind is RequestKind.ACTIVATE and record.installed is not None:
                raise OfflineAlreadyInstalled
            now = self._cfg.clock()
            pending = _live_pending(record, now, self._seen_now(record, now))
            if pending is not None and pending.kind is kind:
                return self._show_again(kind, pending.text, pending.nonce)
            license_id, machine_id = self._cfg.license_id, None
            if kind is RequestKind.RENEW:
                if record.installed is None:
                    raise StateMissing("a renewal needs an installed bundle")
                license_id, machine_id = record.installed.license_id, record.installed.machine_id
            fields = self._fields(kind, license_id, machine_id, machine or MachineInfo(), now)
            request = encode_request(fields, self._cfg.page_base_url)
            self._save(
                replace(
                    record,
                    pending=Pending(
                        kind=kind,
                        nonce=request.nonce,
                        digest=request.digest,
                        text=request.text,
                        created=now,
                        license_id=license_id,
                        machine_id=machine_id,
                    ),
                )
            )
            return request

    def create_deactivation_receipt(self) -> OfflineReceipt:
        """Hand this machine's seat back.

        With a bundle installed it first records the deactivation locally (the bundle's id
        joins the revoked list, the bundle is removed and the licence stops verifying) and
        only then returns the receipt, so a crash in between leaves the licence disabled,
        never the seat held. The customer carries the receipt to the offline activation
        page, which releases the seat.

        Receipts are a list, one per deactivated bundle, because replacing an undelivered
        receipt would strand its seat. At most 16 wait at once; one more is
        :class:`OfflineReceiptLimit` and leaves the installed bundle alone. With nothing
        installed the most recent outstanding receipt is returned again, and with no receipt
        either it is :class:`StateMissing`. A renewal still pending is dropped, since
        nothing is left to renew.

        Returns:
            The receipt: ``request`` is what to carry to the page, ``jti`` keys
            :meth:`clear_deactivation_receipt`. Its ``request.file_name`` carries a digest of
            the bundle id, so the receipts of several bundles never share a file name.
        """
        with self._lock:
            record = self._without_revoked(self._load())
            if record.installed is None or len(record.receipts) >= MAX_RECEIPTS:
                return self._deactivation_without_writing(record)
            return self._write_deactivation()

    def _deactivation_without_writing(self, record: StateRecord) -> OfflineReceipt:
        """The outcome of a deactivation call that stores nothing new (no lock taken)."""
        if record.installed is None:
            if record.receipts:
                return self._receipt_view(self._refreshed(record).receipts[-1])
            raise StateMissing("there is no installed bundle to deactivate")
        raise OfflineReceiptLimit

    def _write_deactivation(self) -> OfflineReceipt:
        with self._exclusive():
            record = self._without_revoked(self._load())
            installed = record.installed
            if installed is None or len(record.receipts) >= MAX_RECEIPTS:
                return self._deactivation_without_writing(record)
            now = self._cfg.clock()
            fields = self._fields(
                RequestKind.DEACTIVATE,
                installed.license_id,
                installed.machine_id,
                MachineInfo(),
                now,
            )
            request = encode_request(fields, self._cfg.page_base_url)
            updated = record.with_tombstone(installed.jti)
            receipt = Receipt(
                jti=installed.jti,
                nonce=request.nonce,
                digest=request.digest,
                text=request.text,
                created=now,
                license_id=installed.license_id,
                machine_id=installed.machine_id,
            )
            pending = record.pending
            if pending is not None and pending.kind is RequestKind.RENEW:
                pending = None
            self._save(
                replace(
                    updated,
                    receipts=(*record.receipts, receipt),
                    installed=None,
                    pending=pending,
                )
            )
            return self._receipt_view(receipt)

    # -- import and verify ------------------------------------------------------------

    def _open(self, text: str, *, live_keys_only: bool) -> OpenedBundle:
        opened = open_bundle(text, self._cfg.trusted_keys, live_keys_only=live_keys_only)
        if not _same(opened.account_id, self._cfg.account_id):
            raise OfflineBundleInvalid
        if not _same(opened.product_id, self._cfg.product_id):
            raise OfflineBundleInvalid
        if not _same(opened.fingerprint, self._cfg.fingerprint):
            raise _FingerprintMismatch("the bundle is bound to another machine fingerprint")
        wanted = self._cfg.license_id
        if wanted is not None and not _same(opened.info.license_id, wanted):
            raise LicenseMismatch("the bundle is for another license")
        return opened

    def _verify_pair(self, opened: OpenedBundle, now: int) -> VerifiedOffline:
        info = opened.info
        try:
            pair = verify_license_and_machine(
                opened.license_file,
                opened.machine_file,
                self._cfg.license_key.reveal(),
                self._cfg.fingerprint,
                self._cfg.trusted_keys,
                self._cfg.verify_options,
                now=now,
            )
        except (InvalidSignature, InvalidTag) as exc:
            raise OfflineBundleInvalid from exc
        wanted = self._cfg.license_id
        if wanted is not None and not _same(str(pair.license.license.id), wanted):
            raise LicenseMismatch("the licence file is for another license")
        if not _same(str(pair.license.license.id), info.license_id) or not _same(
            str(pair.machine.machine.id), info.machine_id
        ):
            raise OfflineBundleInvalid
        if pair.machine.claims.exp != info.exp:
            raise OfflineBundleInvalid
        return VerifiedOffline(
            license=pair.license, machine=pair.machine, bundle=info, trusted_now=now
        )

    def import_bundle(self, bundle_text: str) -> VerifiedOffline:
        """Install the bundle that answers the pending request.

        The order is fixed and strict. The envelope signature is checked against the
        compiled-in key set (live keys only) before anything inside it is decoded. The
        bundle is matched to this account, product and machine, then to the pending request
        (nonce and digest, constant time), screened for revocation, replay and for being
        older than the installed one, and checked against the system time. Its licence and
        machine files then go through the pair verifier with encryption required. Only then
        is the new state stored, atomically.

        The time used is ``max(system clock, bundle iat)`` and the stored time mark is set
        to it, even when that lowers it: importing a renewal is how a device recovers from a
        clock that was once set far forward (``CLOCK_ROLLBACK`` on every start).

        Raises:
            OfflineBundleInvalid: For every envelope or payload failure, including a payload of
                an unknown kind or for another account or product (one fixed message).
            OfflineBundleRevoked: The bundle was deactivated on this device.
            OfflineNoPendingRequest: Nothing pending, or the request is older than 30 days.
            OfflineNonceMismatch: The bundle answers another request.
            OfflineAlreadyInstalled: An activation bundle while one is installed.
            OfflineBundleOutdated: A renewal that is not newer than the installed bundle.
            StateTampered: A damaged record.
            tamga.checkout.errors.OfflineVerificationError: Whatever the pair verifier
                refuses (``FINGERPRINT_MISMATCH``, ``LICENSE_EXPIRED``,
                ``FILE_NOT_YET_VALID`` ...).
        """
        opened = self._open(bundle_text, live_keys_only=True)
        info = opened.info
        with self._lock:
            system_now = self._cfg.clock()  # the one clock read of this call
            # Every refusal is decided before the lock is taken, so a refused import creates
            # neither the state directory nor its lock file. The record is checked again under
            # the lock, because it may have changed while the files were being verified.
            self._gate_import(self._load(), info, system_now)
            now = max(system_now, info.iat)
            verified = self._verify_pair(opened, now)
            with self._exclusive():
                record = self._gate_import(self._load(), info, system_now)
                kept = tuple(r for r in record.receipts if not _same(r.machine_id, info.machine_id))
                for voided in record.receipts:
                    if voided not in kept:
                        self._reminted.pop(voided.jti, None)
                self._save(
                    replace(
                        record,
                        installed=Installed(
                            bundle=opened.canonical,
                            jti=info.jti,
                            iat=info.iat,
                            exp=info.exp,
                            license_id=info.license_id,
                            machine_id=info.machine_id,
                        ),
                        pending=None,
                        # The device now holds a seat for this machine again, so a receipt
                        # that says it handed that seat back is false (A40).
                        receipts=kept,
                        high_water=now,
                    ),
                    reset_mark=True,
                )
            return verified

    def _gate_import(self, record: StateRecord, info: BundleInfo, system_now: int) -> StateRecord:
        """Refuse a bundle that does not answer the pending request; no file is opened."""
        # Revoked first: a deactivated bundle replayed later must say so, not
        # "no request pending".
        if info.jti in record.tombstones:
            raise OfflineBundleRevoked
        record = self._without_revoked(record)
        pending = _live_pending(record, system_now, self._seen_now(record, system_now))
        if pending is None:
            raise OfflineNoPendingRequest
        if (
            pending.kind is not info.kind
            or not _same(pending.nonce, info.request_nonce)
            or not _same(pending.digest, info.request_digest)
            or info.iat < pending.created - PENDING_IAT_SKEW_SECONDS
        ):
            raise OfflineNonceMismatch
        installed = record.installed
        if info.kind is RequestKind.ACTIVATE and installed is not None:
            raise OfflineAlreadyInstalled
        if info.kind is RequestKind.RENEW:
            if installed is None:
                # A25: import never answers STATE_MISSING; nothing is left to renew.
                raise OfflineNoPendingRequest
            if (
                not _same(installed.license_id, info.license_id)
                or not _same(installed.machine_id, info.machine_id)
                or info.iat <= installed.iat
            ):
                raise OfflineBundleOutdated
        # A fresh server-signed bundle is the evidence for the time, so an import does
        # not consult the stored mark: it is the way out of a stuck CLOCK_ROLLBACK.
        if info.iat > system_now + BUNDLE_ISSUED_SKEW_SECONDS:
            raise FileNotYetValid("the bundle was issued after the system time")
        return record

    def _verify_record(self, record: StateRecord, system_now: int) -> VerifiedOffline:
        """Verify the installed bundle of ``record`` at the trusted time; writes nothing."""
        self._refuse_revoked(record)
        installed = record.installed
        if installed is None:
            raise StateMissing("no bundle is installed")
        opened = self._open(installed.bundle, live_keys_only=False)
        now = self._trusted_now(record, system_now)
        if opened.info.iat > now + BUNDLE_ISSUED_SKEW_SECONDS:
            raise FileNotYetValid("the installed bundle was issued after the trusted time")
        return self._verify_pair(opened, now)

    def _raise_stored_mark(self, system_now: int, verified: VerifiedOffline) -> VerifiedOffline:
        """Raise the stored time mark on a freshly loaded record, never on the one verified.

        Verification is slow; writing back the record loaded before it would undo a change
        another activator or process made meanwhile (a deactivation, say). So the record is
        read again under the lock and only ``high_water`` moves, and only upwards. What the
        call is about to report is re-checked on that fresh record (A34, A34b): the same
        bundle must still be installed, and a record is never created from nothing. When a
        different bundle is installed (a concurrent renewal), the fresh record is verified
        once more, under the lock, and that result is returned: one retry, no loop.

        Returns:
            ``verified``, or the result for the bundle that replaced it.

        Raises:
            OfflineBundleRevoked: The bundle was deactivated while it was being verified.
            StateMissing: The bundle was removed meanwhile.
        """
        jti = verified.bundle.jti
        with self._exclusive():
            fresh = self._load()
            installed = fresh.installed
            if installed is None:
                if jti in fresh.tombstones:
                    raise OfflineBundleRevoked
                raise StateMissing("the installed bundle was removed during verification")
            if installed.jti != jti:
                verified = self._verify_record(fresh, system_now)
            else:
                self._refuse_revoked(fresh)
            if fresh.high_water < system_now:
                self._save(replace(fresh, high_water=system_now))
            else:
                self._memo_hw = max(self._memo_hw, system_now)
            return verified

    def verify_installed(self) -> VerifiedOffline:
        """Re-verify the installed bundle: call it at every start and before a gated feature.

        Repeats the signature, account, product and machine checks and verifies the files at
        the trusted time, so an expired bundle is ``LICENSE_EXPIRED`` and a system clock set
        back is :class:`ClockRollback`. A bundle signed by a retired key still verifies
        (any key of the set). A success raises the stored time mark to the system time,
        written at most once a minute. If that write fails the call fails too: a mark that
        cannot be kept is a clock check that silently stopped working. If another process
        deactivates the bundle while it is being verified the call reports
        :class:`OfflineBundleRevoked`; if it renews it, the renewed bundle is verified and
        returned.

        Raises:
            StateMissing: Nothing is installed.
            OfflineBundleRevoked: The bundle was deactivated (here or meanwhile elsewhere).
            ClockRollback: The system clock is behind the highest time this device has seen.
            StateTampered: A damaged record.
            OfflineBundleInvalid: The installed bundle no longer verifies against the key set.
            tamga.checkout.errors.OfflineVerificationError: Expiry, state, mismatch.
        """
        with self._lock:
            record = self._load()
            system_now = self._cfg.clock()  # the one clock read of this call
            verified = self._verify_record(record, system_now)
            if system_now - record.high_water >= HIGH_WATER_PERSIST_SECONDS:
                return self._raise_stored_mark(system_now, verified)
            self._memo_hw = max(self._memo_hw, system_now)
            return verified


def _sdk_id() -> str:
    from tamga import __version__

    return f"tamga-python/{__version__}"
