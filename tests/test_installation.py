"""Installation identity, heartbeat sequence, environment header."""

from __future__ import annotations

import contextlib
import errno
import json
import stat
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
from typing import Any, cast
from uuid import UUID

import httpx
import pytest

from tamga import (
    InstallationIdentity,
    InstallationIdentityError,
    TamgaClient,
    TamgaConfig,
    TamgaError,
    installation_fingerprint,
)
from tamga.client import HeartbeatScheduler
from tamga.models.machine import FingerprintStrength
from tamga.offline import MemoryStateBackend

ACCOUNT = "018f2f3a-0000-7000-8000-000000000001"
MACHINE = UUID("018f2f3a-0000-7000-8000-0000000000b1")
Handler = Callable[[httpx.Request], httpx.Response]


def _client(handler: Handler, **config: Any) -> TamgaClient:
    return TamgaClient(
        TamgaConfig(account_id=ACCOUNT, host="api.tamga.sh", **config),
        transport=httpx.MockTransport(handler),
    )


def _machine(meta: dict[str, Any] | None = None, **attributes: Any) -> httpx.Response:
    body: dict[str, Any] = {
        "data": {"id": str(MACHINE), "type": "machines", "attributes": attributes}
    }
    if meta is not None:
        body["meta"] = meta
    return httpx.Response(200, json=body)


class Recorder:
    """Answers each ping with the next of ``answers`` (the last one repeats)."""

    def __init__(self, *answers: tuple[str | None, str | None]) -> None:
        self.answers = list(answers)
        self.bodies: list[bytes] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.bodies.append(request.content)
        sequence, status = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        meta = None if status is None else {"sequence": sequence, "sequence_status": status}
        return _machine(meta)


def _sent(body: bytes) -> dict[str, Any]:
    meta: dict[str, Any] = json.loads(body)["meta"]
    return meta


def _stored(storage: MemoryStateBackend) -> dict[str, Any]:
    data = storage.load()
    assert data is not None
    record: dict[str, Any] = json.loads(data)
    return record


class FailingStore(MemoryStateBackend):
    fail = False

    def store(self, data: bytes) -> None:
        if self.fail:
            raise OSError("disk full")
        super().store(data)


def test_fingerprint_matches_the_shared_vector() -> None:
    assert installation_fingerprint("2f1e4c9a-7b3d-4e8f-9a41-5b6c7d8e9f00").value == (
        "2b573eac3c2c555872209a38c5f52d28c0d74ec4d040e8a855039484e0b4b186"
    )


def test_identity_is_created_once_and_persisted(tmp_path: Path) -> None:
    path = tmp_path / "identity.json"
    first = InstallationIdentity.from_file(path).id()

    assert UUID(first).version == 4 and first == first.lower()
    assert InstallationIdentity.from_file(path).id() == first
    assert InstallationIdentity.from_file(path).fingerprint() == installation_fingerprint(first)
    if sys.platform != "win32":  # Windows has no POSIX mode: the directory's ACL applies
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert sorted(p.name for p in tmp_path.iterdir()) == ["identity.json", "identity.json.lock"]


@pytest.mark.parametrize(
    "blob",
    [b"", b"not json", b"[]", b'{"v":2}', b'{"v":1,"installation_id":"x","sequence":null}'],
)
def test_an_unreadable_identity_is_never_replaced(blob: bytes) -> None:
    storage = MemoryStateBackend()
    storage.store(blob)

    with pytest.raises(InstallationIdentityError) as caught:
        InstallationIdentity(storage).id()

    assert caught.value.kind == "corrupt"
    assert storage.load() == blob


def test_storage_failures_are_typed(tmp_path: Path) -> None:
    storage = FailingStore()
    storage.fail = True
    with pytest.raises(InstallationIdentityError, match="disk full"):
        InstallationIdentity(storage).id()
    with pytest.raises(InstallationIdentityError) as caught:
        InstallationIdentity.from_file(tmp_path / "missing" / "id").id()
    assert caught.value.kind == "storage"
    with pytest.raises(TypeError):
        InstallationIdentity(cast(Any, object()))


def test_activation_sends_the_installation_fingerprint_and_provenance() -> None:
    seen: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/actions/validate"):
            return httpx.Response(
                200,
                json={
                    "data": None,
                    "meta": {"ts": "2026-01-01T00:00:00Z", "valid": True, "code": "VALID"},
                },
            )
        seen.append(json.loads(request.content)["data"]["attributes"])
        return _machine(fingerprint_strength="INSTALLATION")

    identity = InstallationIdentity(MemoryStateBackend())
    with _client(handler) as client:
        machine = client.machines.activate_machine(UUID(int=1), identity.fingerprint())

    assert seen[0]["fingerprint"] == identity.fingerprint().value
    assert seen[0]["metadata"]["fingerprint"] == {
        "scheme": "tamga-install-v1",
        "source": "installation-id",
    }
    assert machine.fingerprint_strength is FingerprintStrength.INSTALLATION


def test_sequence_is_sent_and_saved_before_returning() -> None:
    storage = MemoryStateBackend()
    identity = InstallationIdentity(storage)
    server = Recorder(("s1", "ENROLLED"), ("s2", "OK"))

    with _client(server) as client:
        first = client.machines.ping_heartbeat_with_sequence(MACHINE, identity)
        assert _stored(storage)["sequence"] == "s1"
        second = client.machines.ping_heartbeat_with_sequence(MACHINE, identity)

    one, two = (_sent(body) for body in server.bodies)
    assert one["sequence"] is None and two["sequence"] == "s1"
    assert one["boot"] == two["boot"]
    assert 16 <= len(one["boot"]) <= 64
    assert (first.sequence_status, second.sequence_status) == ("ENROLLED", "OK")
    assert _stored(storage)["sequence"] == "s2"
    assert one["boot"] not in json.dumps(_stored(storage))


def test_an_answer_without_a_sequence_keeps_the_stored_one() -> None:
    storage = MemoryStateBackend()
    identity = InstallationIdentity(storage)
    server = Recorder(("s1", "ENROLLED"), (None, None))

    with _client(server) as client:
        client.machines.ping_heartbeat_with_sequence(MACHINE, identity)
        answer = client.machines.ping_heartbeat_with_sequence(MACHINE, identity)

    assert answer.sequence_status is None
    assert _stored(storage)["sequence"] == "s1"


def test_a_failed_save_carries_the_server_answer() -> None:
    storage = FailingStore()
    identity = InstallationIdentity(storage)
    identity.id()
    storage.fail = True

    with _client(Recorder(("s1", "OK"))) as client, pytest.raises(InstallationIdentityError) as c:
        client.machines.ping_heartbeat_with_sequence(MACHINE, identity)

    assert c.value.heartbeat.sequence_status == "OK"


def test_ping_without_identity_has_no_body() -> None:
    server = Recorder((None, None))
    with _client(server) as client:
        client.machines.ping_heartbeat(MACHINE)
    assert server.bodies == [b""]


def _run(scheduler: HeartbeatScheduler, monkeypatch: pytest.MonkeyPatch, ticks: int) -> None:
    remaining = [ticks]

    def sleep(_seconds: float) -> None:
        remaining[0] -= 1
        if remaining[0] == 0:
            scheduler.stop()

    monkeypatch.setattr("tamga.client.time.sleep", sleep)
    scheduler.run_forever()


def test_scheduler_reports_every_non_ok_status(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str] = []
    server = Recorder(("s1", "ENROLLED"), ("s2", "OK"), ("s2", "DUPLICATE"))
    with _client(server) as client:
        scheduler = HeartbeatScheduler(
            client.machines,
            MACHINE,
            timedelta(seconds=1),
            identity=InstallationIdentity(MemoryStateBackend()),
            on_sequence_status=lambda status, _machine: seen.append(status),
        )
        _run(scheduler, monkeypatch, 3)

    assert seen == ["ENROLLED", "DUPLICATE"]


def test_scheduler_reports_persistence_failures(monkeypatch: pytest.MonkeyPatch) -> None:
    storage = FailingStore()
    identity = InstallationIdentity(storage)
    identity.id()
    storage.fail = True
    errors: list[str] = []
    statuses: list[str] = []

    with _client(Recorder(("s1", "REGRESSED"))) as client:
        scheduler = HeartbeatScheduler(
            client.machines,
            MACHINE,
            identity=identity,
            on_sequence_error=lambda exc: errors.append(exc.kind),
            on_sequence_status=lambda status, _machine: statuses.append(status),
        )
        _run(scheduler, monkeypatch, 2)

    assert errors == ["storage", "storage"]
    assert statuses == ["REGRESSED", "REGRESSED"]


def test_scheduler_keeps_going_when_the_identity_is_unreadable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    storage = MemoryStateBackend()
    storage.store(b"junk")
    errors: list[str] = []
    server = Recorder(("s1", "OK"))
    with _client(server) as client:
        scheduler = HeartbeatScheduler(
            client.machines,
            MACHINE,
            identity=InstallationIdentity(storage),
            on_sequence_error=lambda exc: errors.append(exc.kind),
        )
        _run(scheduler, monkeypatch, 2)

    assert errors == ["corrupt", "corrupt"]
    assert server.bodies == [b"", b""]


def test_scheduler_without_a_handler_propagates(monkeypatch: pytest.MonkeyPatch) -> None:
    storage = MemoryStateBackend()
    storage.store(b"junk")
    with _client(Recorder(("s1", "OK"))) as client:
        scheduler = HeartbeatScheduler(
            client.machines, MACHINE, identity=InstallationIdentity(storage)
        )
        with pytest.raises(InstallationIdentityError):
            _run(scheduler, monkeypatch, 1)


def test_clone_attributes_are_parsed_and_default() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return _machine(
            clone_status="SUSPECTED",
            clone_detected_at="2026-01-02T03:04:05Z",
            sequence_duplicate_count=2,
        )

    with _client(handler) as client:
        machine = client.machines.get(MACHINE)
    assert (machine.clone_status, machine.sequence_duplicate_count) == ("SUSPECTED", 2)
    assert machine.clone_detected_at is not None

    with _client(lambda _r: _machine()) as client:
        old = client.machines.get(MACHINE)
    assert (old.clone_status, old.clone_detected_at, old.sequence_duplicate_count) == (
        "NONE",
        None,
        0,
    )


def test_environment_header_is_sent_on_api_requests_only() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.path == "/v1/health":
            return httpx.Response(200, json={"status": "ok"})
        return _machine()

    with _client(handler, environment="staging") as client:
        client.machines.get(MACHINE)
        client.machines.ping_heartbeat(MACHINE)
        client.health()
    with _client(handler) as client:
        client.machines.get(MACHINE)

    assert [r.headers.get("Tamga-Environment") for r in seen] == ["staging", "staging", None, None]


def test_a_blank_environment_is_refused() -> None:
    with pytest.raises(ValueError, match="environment"):
        _client(lambda _r: _machine(), environment="  ")


def test_identities_on_one_file_create_one_id(tmp_path: Path) -> None:
    path = tmp_path / "identity"
    with ThreadPoolExecutor(8) as pool:
        ids = set(pool.map(lambda _i: InstallationIdentity.from_file(path).id(), range(8)))

    assert len(ids) == 1
    assert sorted(p.name for p in tmp_path.iterdir()) == ["identity", "identity.lock"]


def test_holders_of_one_file_never_present_the_same_value(tmp_path: Path) -> None:
    sent: list[Any] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(_sent(request.content)["sequence"])
        time.sleep(0.02)
        return _machine({"sequence": f"s{len(sent)}", "sequence_status": "OK"})

    def ping(_index: int) -> None:
        identity = InstallationIdentity.from_file(tmp_path / "identity")
        client.machines.ping_heartbeat_with_sequence(MACHINE, identity)

    with _client(handler) as client, ThreadPoolExecutor(3) as pool:
        list(pool.map(ping, range(3)))

    assert sent == [None, "s1", "s2"]


def test_another_process_is_excluded_until_the_lock_is_released(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "identity"
    InstallationIdentity.from_file(path).id()
    holder = subprocess.Popen(
        [
            sys.executable,
            "-c",
            "import os,sys; from tamga.offline.file_backend import _try_lock; "
            "fd=os.open(sys.argv[1], os.O_RDWR); assert _try_lock(fd); "
            "print('held', flush=True); sys.stdin.read()",
            f"{path}.lock",
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    )
    monkeypatch.setattr("tamga.installation._LOCK_TIMEOUT_SECONDS", 0.2)
    try:
        assert holder.stdout is not None and holder.stdout.readline().strip() == b"held"
        with pytest.raises(InstallationIdentityError, match="another process"):
            InstallationIdentity.from_file(path).id()
    finally:
        holder.communicate(timeout=10)
    assert InstallationIdentity.from_file(path).id()


def test_a_record_that_appears_during_creation_wins(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "identity"
    theirs = InstallationIdentity.from_file(path).id()
    real = Path.read_bytes
    missed: list[bool] = []

    def read_once_empty(self: Path) -> bytes:
        if not missed:
            missed.append(True)
            raise FileNotFoundError
        return real(self)

    monkeypatch.setattr(Path, "read_bytes", read_once_empty)

    assert InstallationIdentity.from_file(path).id() == theirs


@pytest.mark.parametrize("code", [errno.EINVAL, errno.EPERM])
def test_a_volume_without_hard_links_still_creates_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    def no_link(_source: str, _target: str) -> None:
        raise OSError(code, "no hard links here")

    monkeypatch.setattr("tamga.installation.os.link", no_link)
    path = tmp_path / "identity"

    first = InstallationIdentity.from_file(path).id()

    assert InstallationIdentity.from_file(path).id() == first


def test_the_identity_error_is_reported_even_if_the_fallback_ping_fails() -> None:
    storage = MemoryStateBackend()
    storage.store(b"junk")
    errors: list[str] = []

    with _client(lambda _r: httpx.Response(404, json={"errors": []})) as client:
        scheduler = HeartbeatScheduler(
            client.machines,
            MACHINE,
            identity=InstallationIdentity(storage),
            on_sequence_error=lambda exc: errors.append(exc.kind),
        )
        with pytest.raises(TamgaError):
            scheduler.run_forever()

    assert errors == ["corrupt"]


def test_a_storage_without_a_lock_still_works() -> None:
    class Unlocked:
        data: bytes | None = None

        def load(self) -> bytes | None:
            return self.data

        def store(self, data: bytes) -> None:
            self.data = data

    identity = InstallationIdentity(cast(Any, Unlocked()))

    assert identity.id() == identity.id()


def test_an_error_from_releasing_the_lock_is_not_rewritten() -> None:
    class FailingRelease(MemoryStateBackend):
        @contextlib.contextmanager
        def lock(self) -> Iterator[None]:
            yield
            raise RuntimeError("release failed")

    with pytest.raises(RuntimeError, match="release failed"):
        InstallationIdentity(FailingRelease()).id()


def test_a_failing_load_is_typed() -> None:
    class FailingLoad(MemoryStateBackend):
        def load(self) -> bytes | None:
            raise OSError("unreadable")

    with pytest.raises(InstallationIdentityError, match="could not load.*unreadable"):
        InstallationIdentity(FailingLoad()).id()


def _refuse(code: int) -> Callable[..., None]:
    def refuse(*_args: object) -> None:
        raise OSError(code, "refused")

    return refuse


def test_a_volume_that_can_neither_link_nor_rename_reports_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("tamga.installation.os.link", _refuse(errno.EPERM))
    monkeypatch.setattr("tamga.installation.os.replace", _refuse(errno.EACCES))

    with pytest.raises(InstallationIdentityError, match="could not save"):
        InstallationIdentity.from_file(tmp_path / "identity").id()

    assert [p.name for p in tmp_path.iterdir()] == ["identity.lock"]


def test_a_record_written_while_linking_fails_is_adopted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "identity"
    theirs = InstallationIdentity(MemoryStateBackend())
    their_id = theirs.id()

    def lose_the_race(_source: str, _target: Path) -> None:
        path.write_text(json.dumps({"v": 1, "installation_id": their_id, "sequence": None}))
        raise OSError(errno.EPERM, "no hard links")

    monkeypatch.setattr("tamga.installation.os.link", lose_the_race)

    assert InstallationIdentity.from_file(path).id() == their_id


def test_a_record_that_vanishes_is_reported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("tamga.installation.os.link", _refuse(errno.EEXIST))

    with pytest.raises(InstallationIdentityError, match="vanished"):
        InstallationIdentity.from_file(tmp_path / "identity").id()
