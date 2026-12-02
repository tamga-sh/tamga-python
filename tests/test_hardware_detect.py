"""Live detection on whatever machine runs the suite, plus walker robustness and redaction.

The smoke tests never require a particular source to exist: a CI VM may have no disk serial.
They require what must hold anywhere: a second call agrees with the first, or every source
that was tried reports a reason, and nothing crashes. On macOS and Windows runners they also
require the one source that always exists there, so the first run of the native code is
verified rather than merely not-crashing.
"""

from __future__ import annotations

import json
import os
import random
import sys
import traceback
from collections.abc import Callable
from pathlib import Path
from uuid import UUID

import httpx
import pytest

from tamga.client import TamgaClient, TamgaConfig
from tamga.fingerprint import (
    DetectError,
    Detector,
    HardwareFingerprint,
    InvalidNamespaceError,
    InvalidOptionsError,
    NoUsableSourceError,
    Source,
    SourceFailure,
    detect,
)
from tamga.fingerprint.hardware import detector, smbios
from tamga.fingerprint.hardware.linux import LinuxRoot
from tamga.fingerprint.hardware.readers import linux_reader

ACCOUNT = "3f2b8c1e-9d4a-4e6f-a1b2-c3d4e5f60718"
FIXTURES = Path(__file__).parent / "fixtures" / "hardware"


def _outcome(call: Callable[[], HardwareFingerprint]) -> HardwareFingerprint | NoUsableSourceError:
    try:
        return call()
    except NoUsableSourceError as error:
        return error


def _check_reasoned(error: NoUsableSourceError) -> None:
    assert error.attempts or "not-on-this-platform" in str(error)
    for attempt in error.attempts:
        assert isinstance(attempt.reason, SourceFailure)


#: Sources the hosted CI runners are known to have (read in their logs). On a developer machine
#: a source may legitimately be absent, so these are only demanded on GitHub-hosted runners.
HOSTED_RUNNER_SOURCES: dict[str, frozenset[Source]] = {
    "win32": frozenset(
        {
            Source.SMBIOS_SYSTEM_UUID,
            Source.SMBIOS_SERIAL,
            Source.PERMANENT_MAC,
            Source.OS_MACHINE_ID,
        }
    ),
    "darwin": frozenset({Source.PLATFORM_UUID, Source.SMBIOS_SERIAL}),
}
ON_HOSTED_RUNNER = os.environ.get("GITHUB_ACTIONS") == "true"


@pytest.mark.skipif(not ON_HOSTED_RUNNER, reason="only GitHub-hosted runners are known")
@pytest.mark.parametrize("source", list(Source), ids=lambda s: s.value)
def test_hosted_runner_reads_the_sources_it_is_known_to_have(source: Source) -> None:
    if source not in HOSTED_RUNNER_SOURCES.get(sys.platform, frozenset()):
        pytest.skip(f"{source.value} is not expected on {sys.platform} runners")
    result = detect(ACCOUNT, sources=[source], allow_os_install_ids=True)
    assert result.source is source
    assert result == detect(ACCOUNT, sources=[source], allow_os_install_ids=True)


@pytest.mark.parametrize("source", list(Source), ids=lambda s: s.value)
def test_each_source_is_stable_or_reports_a_reason(source: Source) -> None:
    first = _outcome(lambda: detect(ACCOUNT, sources=[source], allow_os_install_ids=True))
    second = _outcome(lambda: detect(ACCOUNT, sources=[source], allow_os_install_ids=True))

    # Printed so a CI log (pytest -rP) shows what each OS's runner really offers. Labels and
    # reason codes only, never a value.
    print(f"hwfp {source.value}: {'ok' if isinstance(first, HardwareFingerprint) else first}")
    if isinstance(first, HardwareFingerprint):
        assert first == second
        assert first.source is source
        assert len(first.value) == 64
    else:
        assert isinstance(second, NoUsableSourceError)
        assert [str(a) for a in first.attempts] == [str(a) for a in second.attempts]
        assert len(first.attempts) == 1
        assert first.attempts[0].source is source
        _check_reasoned(first)


def test_default_detection_is_stable_or_reports_every_source() -> None:
    first = _outcome(lambda: detect(ACCOUNT))
    second = _outcome(lambda: detect(ACCOUNT))

    if isinstance(first, HardwareFingerprint):
        assert first == second
        assert first.source is not Source.OS_MACHINE_ID, "OS-install ids are refused by default"
    else:
        _check_reasoned(first)


def test_the_namespace_changes_the_fingerprint() -> None:
    first = _outcome(lambda: detect(ACCOUNT))
    other = _outcome(lambda: detect("a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11"))
    if isinstance(first, HardwareFingerprint) and isinstance(other, HardwareFingerprint):
        assert first.source is other.source
        assert first.value != other.value


@pytest.mark.skipif(sys.platform != "darwin", reason="IOKit")
def test_macos_runner_has_a_platform_uuid() -> None:
    result = detect(ACCOUNT)
    assert result.source is Source.PLATFORM_UUID
    assert result == detect(ACCOUNT)


@pytest.mark.skipif(sys.platform != "win32", reason="registry")
def test_windows_runner_has_a_machine_guid() -> None:
    result = detect(ACCOUNT, sources=[Source.OS_MACHINE_ID], allow_os_install_ids=True)
    assert result.source is Source.OS_MACHINE_ID
    assert result == detect(ACCOUNT, sources=[Source.OS_MACHINE_ID], allow_os_install_ids=True)


@pytest.mark.skipif(sys.platform != "win32", reason="Win32 API")
def test_windows_default_order_reports_what_the_runner_has() -> None:
    outcome = _outcome(lambda: detect(ACCOUNT))
    if isinstance(outcome, HardwareFingerprint):
        assert outcome.source in {
            Source.SMBIOS_SYSTEM_UUID,
            Source.SMBIOS_SERIAL,
            Source.BOOT_DISK_SERIAL,
            Source.PERMANENT_MAC,
        }
    else:
        _check_reasoned(outcome)


def test_detector_class_and_function_agree() -> None:
    by_class = _outcome(Detector(ACCOUNT).detect)
    by_function = _outcome(lambda: detect(ACCOUNT))
    if isinstance(by_class, HardwareFingerprint):
        assert by_class == by_function
    else:
        assert isinstance(by_function, NoUsableSourceError)


def test_uuid_object_namespace_is_accepted() -> None:
    by_text = _outcome(lambda: detect(ACCOUNT))
    by_uuid = _outcome(lambda: detect(UUID(ACCOUNT)))
    if isinstance(by_text, HardwareFingerprint):
        assert by_text == by_uuid


def test_errors_are_detect_errors_and_never_value_errors_from_the_os() -> None:
    with pytest.raises(InvalidNamespaceError) as namespace_error:
        detect("acme-corp")
    with pytest.raises(InvalidOptionsError) as options_error:
        detect(ACCOUNT, sources=[])
    assert isinstance(namespace_error.value, DetectError)
    assert isinstance(options_error.value, DetectError)
    assert "acme-corp" not in str(namespace_error.value)


# --- client ------------------------------------------------------------------------------


def _client(account_id: str) -> TamgaClient:
    config = TamgaConfig(account_id=account_id, host="api.tamga.sh")
    return TamgaClient(config, transport=httpx.MockTransport(lambda request: httpx.Response(500)))


def test_client_takes_the_namespace_from_the_account_id() -> None:
    with _client(ACCOUNT) as client:
        by_client = _outcome(client.detect_fingerprint)
    by_function = _outcome(lambda: detect(ACCOUNT))
    if isinstance(by_client, HardwareFingerprint):
        assert by_client == by_function
    else:
        assert isinstance(by_function, NoUsableSourceError)


def test_client_with_a_slug_account_refuses_and_accepts_an_explicit_uuid() -> None:
    with _client("acme-corp") as client:
        with pytest.raises(InvalidNamespaceError):
            client.detect_fingerprint()
        explicit = _outcome(lambda: client.detect_fingerprint(account_id=ACCOUNT))
    if isinstance(explicit, HardwareFingerprint):
        assert explicit == detect(ACCOUNT)


def test_client_passes_the_pin_and_the_opt_in_through() -> None:
    with _client(ACCOUNT) as client:
        with pytest.raises(InvalidOptionsError):
            client.detect_fingerprint(sources=[Source.OS_MACHINE_ID])
        outcome = _outcome(
            lambda: client.detect_fingerprint(
                sources=[Source.OS_MACHINE_ID], allow_os_install_ids=True
            )
        )
    if isinstance(outcome, HardwareFingerprint):
        assert outcome.source is Source.OS_MACHINE_ID


# --- the SMBIOS walker never raises and never reads out of bounds ------------------------

FUZZ_ROUNDS = 4000


def _seed_tables() -> list[bytes]:
    cases = json.loads((FIXTURES / "smbios.json").read_text(encoding="utf-8"))["cases"]
    return [bytes.fromhex(case["table_hex"]) for case in cases]


def test_smbios_walker_survives_arbitrary_bytes() -> None:
    rng = random.Random(0xB10C)
    for _ in range(FUZZ_ROUNDS):
        blob = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 200)))
        smbios.parse_table((rng.randrange(0, 4), rng.randrange(0, 10)), blob)
        smbios.parse_raw(blob)


def test_smbios_walker_survives_mutated_and_truncated_real_tables() -> None:
    rng = random.Random(0x5EED)
    seeds = _seed_tables()
    for _ in range(FUZZ_ROUNDS):
        table = bytearray(rng.choice(seeds))
        for _ in range(rng.randrange(1, 6)):
            if table:
                table[rng.randrange(len(table))] = rng.randrange(256)
        cut = bytes(table[: rng.randrange(0, len(table) + 1)])
        smbios.parse_table((2, 6), cut)
        header = bytes([0, 3, 0, 0]) + rng.randrange(0, 2**32).to_bytes(4, "little")
        smbios.parse_raw(header + cut)


# --- redaction ---------------------------------------------------------------------------


@pytest.mark.skipif(
    sys.platform == "win32", reason="the tree needs symlinks and ':' in names (Unix only)"
)
def test_no_raw_value_appears_in_results_or_errors(tmp_path: Path) -> None:
    manifest = json.loads(
        (FIXTURES / "linux-tree" / "detect-all-sources-present.json").read_text(encoding="utf-8")
    )
    secrets = [
        manifest["files"]["run/udev/data/b8:0"],
        manifest["files"]["etc/machine-id"],
        "52:54:00:12:34:56",
        "4c4c4544-0042-3510-8039-b7c04f594d32",
        "DISK-SERIAL-1",
    ]
    root = tmp_path / "root"
    for rel, text in manifest["files"].items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    for rel in manifest["dirs"]:
        (root / rel).mkdir(parents=True, exist_ok=True)
    for rel, target in manifest["symlinks"].items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).symlink_to(target)

    read = linux_reader(LinuxRoot(str(root)))
    spec = detector.platform_spec("linux")
    result = detector.run_detection(spec, read, ACCOUNT)
    rendered = [repr(result), str(result), json.dumps(result.metadata())]
    with pytest.raises(NoUsableSourceError) as excinfo:
        detector.run_detection(spec, read, ACCOUNT, sources=[Source.PLATFORM_UUID])
    rendered += [str(excinfo.value), repr(excinfo.value), *map(str, excinfo.value.attempts)]

    for text in rendered:
        for secret in secrets:
            assert secret.strip() not in text


@pytest.mark.skipif(sys.platform == "win32", reason="the tree needs symlinks and ':' in names")
def test_failures_carry_no_raw_value_in_message_chain_or_traceback(tmp_path: Path) -> None:
    secrets = ["SECRET-DISK-1", "SECRET-ID-2", "SECRET:MAC:3"]
    root = tmp_path / "root"
    for rel, text in {
        "proc/self/mountinfo": "22 1 8:0 / / rw - ext4 /dev/x rw\n",
        "run/udev/data/b8:0": "E:ID_SERIAL_SHORT=SECRET-DISK-1\x01\n",
        "etc/machine-id": "SECRET-ID-2\x01\n",
        "sys/class/net/eth0/address": "SECRET:MAC:3\n",
        "sys/class/net/eth0/addr_assign_type": "0\n",
        "sys/devices/pci0/block/sda/dev": "8:0\n",
    }.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode())
    (root / "sys/dev/block").mkdir(parents=True)
    (root / "sys/dev/block/8:0").symlink_to("../../devices/pci0/block/sda")
    (root / "sys/class/net/eth0/device").symlink_to("../../../devices/pci0")
    (root / "sys/devices/pci0/subsystem").symlink_to("../../bus/pci")

    with pytest.raises(NoUsableSourceError) as excinfo:
        detector.run_detection(
            detector.platform_spec("linux"),
            linux_reader(LinuxRoot(str(root))),
            ACCOUNT,
            allow_os_install_ids=True,
        )

    error = excinfo.value
    rendered = "".join(traceback.format_exception(error)) + repr(error) + str(error)
    rendered += repr(error.args) + "".join(repr(a) + str(a) for a in error.attempts)
    link: BaseException | None = error
    while link is not None:  # the whole __cause__/__context__ chain
        rendered += repr(link) + str(link)
        link = link.__cause__ or link.__context__
    for secret in secrets:
        assert secret not in rendered
    assert {a.source for a in error.attempts} == {
        Source.BOOT_DISK_SERIAL,
        Source.PERMANENT_MAC,
        Source.OS_MACHINE_ID,
    }
