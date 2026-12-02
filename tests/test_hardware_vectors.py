"""The shared ``tamga-hw-v1`` vectors, iterated file by file.

``tests/fixtures/hardware/`` is a byte-for-byte copy of the contract's ``vectors/`` (see its
``PROVENANCE.md``). They were produced by an independent generator, not by any SDK, so a
disagreement here is a disagreement with the contract. Nothing under that folder may be edited;
a case that cannot pass is reported by its name instead.

Every test iterates a file instead of restating its cases, and each file's case count is
asserted because a parametrised test over an emptied list passes vacuously.
"""

from __future__ import annotations

import functools
import hashlib
import importlib.util
import json
import os
import random
import sys
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest

from tamga.fingerprint import (
    HardwareFingerprint,
    InvalidNamespaceError,
    InvalidOptionsError,
    NoUsableSourceError,
    ReservedMetadataKeyError,
    Source,
    SourceFailure,
    Strength,
    activation_metadata,
)
from tamga.fingerprint.hardware import detector, namespace, normalise, placeholder, smbios, udev
from tamga.fingerprint.hardware import windows as windows_reader
from tamga.fingerprint.hardware.linux import LinuxRoot
from tamga.fingerprint.hardware.model import ReadFailure
from tamga.fingerprint.hardware.readers import linux_reader

FIXTURES = Path(__file__).parent / "fixtures" / "hardware"
TREE_DIR = FIXTURES / "linux-tree"

# The linux-tree reader needs symlinks and ':' in file names, so a Windows runner skips it
# (the Linux reader is not used there). Every other vector file runs on every OS.
needs_unix = pytest.mark.skipif(
    sys.platform == "win32", reason="linux-tree manifests need symlinks and ':' in names"
)


def _load(name: str) -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    return loaded


def _ids(cases: list[dict[str, Any]]) -> list[str]:
    return [str(case["name"]) for case in cases]


def _expect_reading(reading: str | SourceFailure, expect: dict[str, str]) -> None:
    if "value" in expect:
        assert not isinstance(reading, SourceFailure)
        assert reading == expect["value"]
    else:
        assert reading is SourceFailure(expect["reason"])


SMBIOS = _load("smbios.json")["cases"]
SMBIOS_RAW = _load("smbios-raw.json")["cases"]
UDEV = _load("linux-udev.json")["cases"]
NORMALISE = _load("normalise.json")["cases"]
PLACEHOLDERS = _load("placeholders.json")
HW_FINGERPRINT = _load("hardware-fingerprint.json")
METADATA = _load("metadata.json")["cases"]
DETECTOR = _load("detector.json")["cases"]
WINDOWS = _load("windows-buffers.json")
TREES = sorted(TREE_DIR.glob("*.json"))


def test_the_copied_vectors_are_the_frozen_set() -> None:
    frozen = (FIXTURES / "FROZEN").read_text(encoding="utf-8")
    assert "scheme: tamga-hw-v1" in frozen
    counts = {
        "smbios": len(SMBIOS),
        "smbios-raw": len(SMBIOS_RAW),
        "udev": len(UDEV),
        "normalise": len(NORMALISE),
        "placeholders": len(PLACEHOLDERS["cases"]),
        "fingerprints": len(HW_FINGERPRINT["vectors"]),
        "invalid-namespaces": len(HW_FINGERPRINT["invalid_namespaces"]),
        "metadata": len(METADATA),
        "detector": len(DETECTOR),
        "storage-descriptors": len(WINDOWS["storage_descriptors"]),
        "disk-extents": len(WINDOWS["disk_extents"]),
        "adapters": len(WINDOWS["adapters"]),
        "trees": len(TREES),
    }
    assert counts == {
        "smbios": 179,
        "smbios-raw": 39,
        "udev": 72,
        "normalise": 159,
        "placeholders": 122,
        "fingerprints": 32,
        "invalid-namespaces": 25,
        "metadata": 37,
        "detector": 97,
        "storage-descriptors": 27,
        "disk-extents": 22,
        "adapters": 30,
        "trees": 109,
    }


# --- SMBIOS ------------------------------------------------------------------------------


def _check_smbios(fields: smbios.SmbiosFields, expect: dict[str, Any]) -> None:
    _expect_reading(fields.system_uuid, expect["system_uuid"])
    _expect_reading(fields.system_serial, expect["system_serial"])
    _expect_reading(fields.board_serial, expect["board_serial"])


@pytest.mark.parametrize("case", SMBIOS, ids=_ids(SMBIOS))
def test_smbios_table_walk(case: dict[str, Any]) -> None:
    major, minor = case["version"]
    fields = smbios.parse_table((major, minor), bytes.fromhex(case["table_hex"]))
    _check_smbios(fields, case["expect"])


@pytest.mark.parametrize("case", SMBIOS_RAW, ids=_ids(SMBIOS_RAW))
def test_smbios_raw_buffer(case: dict[str, Any]) -> None:
    _check_smbios(smbios.parse_raw(bytes.fromhex(case["raw_hex"])), case["expect"])


# --- udev --------------------------------------------------------------------------------


@pytest.mark.parametrize("case", UDEV, ids=_ids(UDEV))
def test_udev_text_to_disk_serial(case: dict[str, Any]) -> None:
    data = bytes.fromhex(case["text_hex"]) if "text_hex" in case else case["text"].encode("utf-8")
    _expect_reading(udev.parse_disk_serial(data), case["expect"])


# --- normalisation and placeholders ------------------------------------------------------


def _normalise(case: dict[str, Any]) -> str | None:
    kind = case["kind"]
    if kind == "uuid-bytes":
        major, minor = case["version"]
        return normalise.uuid_from_bytes(bytes.fromhex(case["input"]), (major, minor))
    if kind == "serial-bytes":
        return normalise.serial(bytes.fromhex(case["input_hex"]))
    if kind == "machine-id-bytes":
        return normalise.machine_id(bytes.fromhex(case["input_hex"]))
    if kind == "mac-bytes":
        return normalise.mac_from_bytes(bytes.fromhex(case["input"]))
    text = case["input"].encode("utf-8")
    functions = {
        "uuid-text": normalise.uuid_from_text,
        "serial": normalise.serial,
        "mac-text": normalise.mac_from_text,
        "machine-id": normalise.machine_id,
    }
    return functions[kind](text)


@pytest.mark.parametrize("case", NORMALISE, ids=_ids(NORMALISE))
def test_normalisation(case: dict[str, Any]) -> None:
    result = _normalise(case)
    if "value" in case["expect"]:
        assert result == case["expect"]["value"]
    else:
        assert result is None


@pytest.mark.parametrize("case", PLACEHOLDERS["cases"], ids=_ids(PLACEHOLDERS["cases"]))
def test_placeholder_verdicts(case: dict[str, Any]) -> None:
    assert placeholder.is_placeholder(case["value"]) is (case["expect"] == "placeholder")


def test_placeholder_table_matches_the_contract_lists() -> None:
    lists = PLACEHOLDERS["lists"]
    assert set(lists["uuids"]) == set(placeholder.PLACEHOLDER_UUIDS)
    assert set(lists["strings"]) == set(placeholder.PLACEHOLDER_STRINGS)


# --- hash, namespace, metadata -----------------------------------------------------------


@pytest.mark.parametrize("case", HW_FINGERPRINT["vectors"], ids=_ids(HW_FINGERPRINT["vectors"]))
def test_hardware_fingerprint_hash(case: dict[str, Any]) -> None:
    source = Source(case["source"])
    assert source.strength.value == case["strength"]
    checked = namespace.validate_namespace(case["namespace"])
    assert namespace.hash_value(checked, source, case["value"]) == case["fingerprint"]


@pytest.mark.parametrize(
    "case",
    HW_FINGERPRINT["invalid_namespaces"],
    ids=_ids(HW_FINGERPRINT["invalid_namespaces"]),
)
def test_invalid_namespaces_are_refused(case: dict[str, Any]) -> None:
    with pytest.raises(InvalidNamespaceError):
        namespace.validate_namespace(case["namespace"])


@pytest.mark.parametrize("case", METADATA, ids=_ids(METADATA))
def test_activation_metadata(case: dict[str, Any]) -> None:
    spec = case["input"]
    fingerprint: str | HardwareFingerprint
    if spec["kind"] == "detected":
        fingerprint = HardwareFingerprint(
            value="0" * 64, source=Source(spec["source"]), strength=Strength(spec["strength"])
        )
    else:
        fingerprint = spec["value"]
    if case["expect"].get("error") == "reserved-key":
        with pytest.raises(ReservedMetadataKeyError, match="fingerprint"):
            activation_metadata(fingerprint, case["caller_metadata"])
        return
    result = activation_metadata(fingerprint, case["caller_metadata"])
    assert result == case["expect"]["metadata"]
    if spec["kind"] == "custom":
        assert spec["value"] not in json.dumps(result)


# --- Windows buffers (parsers run on every OS) -------------------------------------------


@pytest.mark.parametrize(
    "case", WINDOWS["storage_descriptors"], ids=_ids(WINDOWS["storage_descriptors"])
)
def test_windows_storage_descriptor(case: dict[str, Any]) -> None:
    try:
        raw = windows_reader.parse_storage_descriptor_serial(bytes.fromhex(case["buffer_hex"]))
    except ReadFailure as failure:
        reading: str | SourceFailure = failure.reason
    else:
        reading = placeholder.gate(normalise.serial(raw))
    _expect_reading(reading, case["expect"])


@pytest.mark.parametrize("case", WINDOWS["disk_extents"], ids=_ids(WINDOWS["disk_extents"]))
def test_windows_disk_extents(case: dict[str, Any]) -> None:
    buffer = bytes.fromhex(case["buffer_hex"])
    if "reason" in case["expect"]:
        with pytest.raises(ReadFailure) as excinfo:
            windows_reader.parse_disk_extents(buffer)
        assert excinfo.value.reason is SourceFailure(case["expect"]["reason"])
    else:
        assert windows_reader.parse_disk_extents(buffer) == case["expect"]["disk_number"]


@pytest.mark.parametrize("case", WINDOWS["adapters"], ids=_ids(WINDOWS["adapters"]))
def test_windows_adapter_selection(case: dict[str, Any]) -> None:
    rows = [
        (
            adapter["adapter_name"].encode("utf-8"),
            adapter["if_type"],
            bytes.fromhex(adapter["physical_address_hex"]),
        )
        for adapter in case["adapters"]
    ]
    try:
        chosen = windows_reader.pick_adapter_mac(rows)
    except ReadFailure as failure:
        reading: str | SourceFailure = failure.reason
    else:
        mac = normalise.mac_from_bytes(chosen)
        assert mac is not None
        reading = mac
    _expect_reading(reading, case["expect"])


# --- Detector over mocked readers --------------------------------------------------------


class _MockReader:
    """Serves finished results; reading a key the case does not list fails the test."""

    def __init__(self, readers: dict[str, dict[str, str]]) -> None:
        self._readers = readers
        self.reads = 0

    def __call__(self, key: str) -> str:
        self.reads += 1
        if key not in self._readers:
            raise AssertionError(f"reader {key!r} must not be called")
        result = self._readers[key]
        if "value" in result:
            return result["value"]
        raise ReadFailure(SourceFailure(result["reason"]))


def _run_detection(
    platform: str,
    read: _MockReader | Any,
    ns: str,
    sources: list[str] | None,
    allow_os_install_ids: bool,
) -> HardwareFingerprint:
    return detector.run_detection(
        detector.platform_spec(platform),
        read,
        ns,
        sources=sources,
        allow_os_install_ids=allow_os_install_ids,
    )


def _check_detection(expect: dict[str, Any], run: Any) -> None:
    error = expect.get("error")
    if error is None:
        result = run()
        assert result.value == expect["fingerprint"]
        assert result.source.value == expect["source"]
        assert result.strength.value == expect["strength"]
    elif error == "no-usable-source":
        with pytest.raises(NoUsableSourceError) as excinfo:
            run()
        attempts = [(a.source.value, a.reason.value) for a in excinfo.value.attempts]
        assert attempts == [(r["source"], r["reason"]) for r in expect["reasons"]]
        if not expect["reasons"]:
            assert expect.get("reason") == "not-on-this-platform"
            assert "not-on-this-platform" in str(excinfo.value)
    elif error == "invalid-namespace":
        with pytest.raises(InvalidNamespaceError):
            run()
    elif error == "invalid-options":
        with pytest.raises(InvalidOptionsError):
            run()
    else:
        raise AssertionError(f"unknown expectation {error!r}")


@pytest.mark.parametrize("case", DETECTOR, ids=_ids(DETECTOR))
def test_detector_over_mocked_readers(case: dict[str, Any]) -> None:
    read = _MockReader(case["readers"])
    _check_detection(
        case["expect"],
        lambda: _run_detection(
            case["platform"],
            read,
            case["namespace"],
            case["sources"],
            case["allow_os_install_ids"],
        ),
    )
    if "reads" in case["expect"]:
        assert read.reads == case["expect"]["reads"]


# --- Linux trees -------------------------------------------------------------------------


def _materialise(manifest: dict[str, Any], root: Path) -> None:
    for rel in manifest.get("dirs", []):
        (root / rel).mkdir(parents=True, exist_ok=True)
    for rel, text in manifest.get("files", {}).items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode("utf-8"))
    for rel, data in manifest.get("files_hex", {}).items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(bytes.fromhex(data))
    for rel, target in manifest.get("symlinks", {}).items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(target, path)


@needs_unix
@pytest.mark.parametrize("manifest_path", TREES, ids=[p.stem for p in TREES])
def test_linux_tree(manifest_path: Path, tmp_path: Path) -> None:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    root = tmp_path / "root"
    root.mkdir()
    _materialise(manifest, root)
    read = linux_reader(LinuxRoot(str(root)))

    for label, expect in manifest.get("expect", {}).items():
        try:
            reading: str | SourceFailure = read(label)
        except ReadFailure as failure:
            reading = failure.reason
        _expect_reading(reading, expect)

    for entry in manifest.get("detect", []):
        _check_detection(
            entry["expect"],
            functools.partial(
                _run_detection,
                "linux",
                read,
                entry["namespace"],
                entry["sources"],
                entry["allow_os_install_ids"],
            ),
        )


def test_uuid_namespaces_may_be_passed_as_uuid_objects() -> None:
    value = UUID("3f2b8c1e-9d4a-4e6f-a1b2-c3d4e5f60718")
    assert namespace.validate_namespace(value) == str(value)


def test_the_vendored_vectors_match_their_manifest() -> None:
    """Every copied file still has the hash the contract pinned; nothing was edited or lost."""
    lines = (FIXTURES / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
    pinned = {}
    for line in lines:
        digest, _, relative = line.partition("  ")
        pinned[relative] = digest
    assert len(pinned) == 130
    for relative, digest in pinned.items():
        data = (FIXTURES / relative).read_bytes()
        assert hashlib.sha256(data).hexdigest() == digest, relative
    on_disk = {
        path.relative_to(FIXTURES).as_posix()
        for path in FIXTURES.rglob("*")
        if path.is_file() and "__pycache__" not in path.parts
    }
    assert on_disk - set(pinned) == {"MANIFEST.sha256", "FROZEN", "PROVENANCE.md"}


def _load_reference_model() -> Any:
    spec = importlib.util.spec_from_file_location("hwfp_ref", FIXTURES / "generate" / "ref.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _as_pair(reading: str | SourceFailure) -> tuple[str, str]:
    if isinstance(reading, SourceFailure):
        return ("reason", reading.value)
    return ("value", reading)


def test_smbios_walker_agrees_with_the_independent_reference_on_mutated_tables() -> None:
    """Differential check against the contract's reference model, not only "does not raise"."""
    ref = _load_reference_model()
    rng = random.Random(0xD1FF)
    seeds = [bytes.fromhex(case["table_hex"]) for case in SMBIOS]
    for _ in range(3000):
        table = bytearray(rng.choice(seeds))
        for _ in range(rng.randrange(0, 5)):
            if table:
                table[rng.randrange(len(table))] = rng.randrange(256)
        data = bytes(table[: rng.randrange(0, len(table) + 1)])
        version = (rng.randrange(0, 4), rng.randrange(0, 10))

        mine = smbios.parse_table(version, data)
        expected = ref.smbios_extract(version, data)

        assert _as_pair(mine.system_uuid) == expected["system_uuid"]
        assert _as_pair(mine.system_serial) == expected["system_serial"]
        assert _as_pair(mine.board_serial) == expected["board_serial"]
