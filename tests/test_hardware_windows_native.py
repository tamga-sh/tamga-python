"""The Windows reader's native-call logic, driven with fake Win32 objects.

The success paths against the real OS run in the Windows smoke job (``test_hardware_detect``).
These tests inject fake ``kernel32``/``iphlpapi``/``winreg`` behaviour to reach the failure
mappings and the bounds checks that a healthy runner never triggers. They only run on Windows,
because the native block is only defined there.
"""

from __future__ import annotations

import ctypes
import struct
import sys
from types import SimpleNamespace
from typing import Any

import pytest

from tamga.fingerprint.hardware import windows
from tamga.fingerprint.hardware.model import ReadFailure, SourceFailure

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Win32 native block")

ACCESS_DENIED = 5
NOT_FOUND = 2
MORE_DATA = 234
OVERFLOW = 111


def _last_error(monkeypatch: pytest.MonkeyPatch, code: int) -> None:
    monkeypatch.setattr(windows.ctypes, "get_last_error", lambda: code)


def _reason(excinfo: pytest.ExceptionInfo[ReadFailure]) -> SourceFailure:
    return excinfo.value.reason


# --- GetSystemFirmwareTable ---------------------------------------------------------------


def _firmware_fake(sizes: list[int], payload: bytes = b"") -> Any:
    calls = iter(sizes)

    def call(signature: int, table_id: int, buf: Any, size: int) -> int:
        result = next(calls)
        if buf is not None and payload:
            ctypes.memmove(buf, payload, min(len(payload), size))
        return result

    return SimpleNamespace(GetSystemFirmwareTable=call)


def test_smbios_size_query_failure_maps_the_last_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(windows, "_kernel32", lambda: _firmware_fake([0]))
    _last_error(monkeypatch, ACCESS_DENIED)
    with pytest.raises(ReadFailure) as excinfo:
        windows.read_smbios_raw()
    assert _reason(excinfo) is SourceFailure.PERMISSION_DENIED


def test_smbios_absurd_size_is_an_io_error_not_an_allocation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(windows, "_kernel32", lambda: _firmware_fake([0x7FFFFFFF]))
    with pytest.raises(ReadFailure) as excinfo:
        windows.read_smbios_raw()
    assert _reason(excinfo) is SourceFailure.IO_ERROR


def test_smbios_data_call_failure_maps_the_last_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(windows, "_kernel32", lambda: _firmware_fake([16, 0]))
    _last_error(monkeypatch, NOT_FOUND)
    with pytest.raises(ReadFailure) as excinfo:
        windows.read_smbios_raw()
    assert _reason(excinfo) is SourceFailure.MISSING


def test_smbios_returns_only_the_bytes_written(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(windows, "_kernel32", lambda: _firmware_fake([16, 10], b"0123456789ABCDEF"))
    assert windows.read_smbios_raw() == b"0123456789"


# --- boot-disk serial ---------------------------------------------------------------------


def _extents(*disks: int) -> bytes:
    body = struct.pack("<I4x", len(disks))
    for number in disks:
        body += struct.pack("<I4xQQ", number, 0, 1 << 30)
    return body


def _descriptor(serial: bytes) -> bytes:
    header = bytearray(36)
    struct.pack_into("<I", header, 24, 36)
    data = bytes(header) + serial + b"\x00"
    struct.pack_into("<I", header, 4, len(data))
    return bytes(header) + serial + b"\x00"


class _Disk:
    """A scripted kernel32: records opened paths and closed handles."""

    def __init__(
        self,
        *,
        windir: str = "C:\\Windows",
        handles: tuple[int, ...] = (11, 12),
        volume: list[tuple[bool, int, bytes]] | None = None,
        storage: list[tuple[bool, int, bytes]] | None = None,
    ) -> None:
        self.windir = windir
        self.handles = list(handles)
        self.volume = list(volume or [])
        self.storage = list(storage or [])
        self.opened: list[str] = []
        self.closed: list[int] = []
        self._error = 0

    def GetSystemWindowsDirectoryW(self, buf: Any, size: int) -> int:  # noqa: N802
        buf.value = self.windir
        return len(self.windir)

    def CreateFileW(self, path: str, *rest: Any) -> int | None:  # noqa: N802
        self.opened.append(path)
        return self.handles.pop(0) if self.handles else None

    def CloseHandle(self, handle: int) -> int:  # noqa: N802
        self.closed.append(handle)
        return 1

    def DeviceIoControl(  # noqa: N802
        self,
        handle: int,
        code: int,
        in_ptr: Any,
        in_len: int,
        out: Any,
        out_size: int,
        ret: Any,
        _o: Any,
    ) -> int:
        script = (
            self.volume if code == windows._IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS else self.storage
        )
        ok, error, data = script.pop(0)
        data = data[:out_size]
        ctypes.memmove(out, data, len(data))
        ret._obj.value = len(data)
        self._error = error
        return 1 if ok else 0


def _install(monkeypatch: pytest.MonkeyPatch, disk: _Disk) -> None:
    monkeypatch.setattr(windows, "_kernel32", lambda: disk)
    monkeypatch.setattr(windows.ctypes, "get_last_error", lambda: disk._error)


def test_boot_disk_serial_reads_the_lowest_extent_and_closes_every_handle(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    two = _extents(3, 1)
    disk = _Disk(
        volume=[(False, MORE_DATA, two[:32]), (True, 0, two)],
        storage=[(True, 0, _descriptor(b"SN-LOW")[:36]), (True, 0, _descriptor(b"SN-LOW"))],
    )
    _install(monkeypatch, disk)

    assert windows.read_boot_disk_serial() == b"SN-LOW"
    assert disk.opened == ["\\\\.\\C:", "\\\\.\\PhysicalDrive1"]
    assert disk.closed == [11, 12]


def test_boot_disk_serial_bad_windows_directory_is_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    disk = _Disk(windir="\\\\server")
    _install(monkeypatch, disk)
    with pytest.raises(ReadFailure) as excinfo:
        windows.read_boot_disk_serial()
    assert _reason(excinfo) is SourceFailure.MISSING
    assert disk.opened == []


def test_boot_disk_serial_volume_open_failure_maps_the_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    disk = _Disk(handles=())
    disk._error = ACCESS_DENIED
    _install(monkeypatch, disk)
    with pytest.raises(ReadFailure) as excinfo:
        windows.read_boot_disk_serial()
    assert _reason(excinfo) is SourceFailure.PERMISSION_DENIED


@pytest.mark.parametrize(
    ("volume", "reason"),
    [
        ([(False, 1117, b"")], SourceFailure.IO_ERROR),
        ([(False, MORE_DATA, b"\x00\x00")], SourceFailure.IO_ERROR),
        ([(False, MORE_DATA, struct.pack("<I4x", 0))], SourceFailure.MISSING),
        ([(False, MORE_DATA, struct.pack("<I4x", 0xFFFFFFFF))], SourceFailure.MISSING),
        (
            [(False, MORE_DATA, struct.pack("<I4x", 1))] * 2,
            SourceFailure.IO_ERROR,
        ),
    ],
    ids=["other-error", "short-more-data", "zero-count", "absurd-count", "never-fits"],
)
def test_boot_disk_serial_volume_extent_failures(
    monkeypatch: pytest.MonkeyPatch, volume: list[tuple[bool, int, bytes]], reason: SourceFailure
) -> None:
    disk = _Disk(volume=volume)
    _install(monkeypatch, disk)
    with pytest.raises(ReadFailure) as excinfo:
        windows.read_boot_disk_serial()
    assert _reason(excinfo) is reason
    assert disk.closed == [11], "the volume handle is closed on every path"


@pytest.mark.parametrize(
    "storage",
    [
        [(False, 1117, b"")],
        [(True, 0, _descriptor(b"X")[:36]), (False, 1117, b"")],
    ],
    ids=["query-fails", "data-call-fails"],
)
def test_boot_disk_serial_storage_query_failures(
    monkeypatch: pytest.MonkeyPatch, storage: list[tuple[bool, int, bytes]]
) -> None:
    disk = _Disk(volume=[(True, 0, _extents(0))], storage=storage)
    _install(monkeypatch, disk)
    with pytest.raises(ReadFailure) as excinfo:
        windows.read_boot_disk_serial()
    assert _reason(excinfo) is SourceFailure.IO_ERROR
    assert disk.closed == [11, 12]


# --- adapters -----------------------------------------------------------------------------


def _layout(buf: Any, entries: list[dict[str, Any]]) -> None:
    """Lay adapters out in ``buf``, chained by ``Next`` pointers, names after the chain."""
    base = ctypes.addressof(buf)
    stride = ctypes.sizeof(windows._AdapterPrefix)
    name_at = stride * len(entries) + 16
    for index, spec in enumerate(entries):
        node = windows._AdapterPrefix.from_address(base + index * stride)
        node.Length = spec.get("length", stride)
        node.IfType = spec["if_type"]
        address = spec["address"]
        node.PhysicalAddressLength = spec.get("address_length", len(address))
        for position, byte in enumerate(address):
            node.PhysicalAddress[position] = byte
        name = spec["name"]
        if name is not None:
            buf[name_at : name_at + len(name) + 1] = name + b"\x00"
            node.AdapterName = base + name_at
            name_at += len(name) + 1
        if "name_pointer" in spec:
            node.AdapterName = spec["name_pointer"]
        last = index + 1 == len(entries)
        node.Next = spec.get("next", 0 if last else base + (index + 1) * stride)


def _adapter_buffer(entries: list[dict[str, Any]], size: int = 4096) -> Any:
    buf = ctypes.create_string_buffer(size)
    _layout(buf, entries)
    return buf


def test_adapter_walk_reads_a_chain_and_skips_malformed_nodes() -> None:
    mac = bytes([2, 0, 0, 0, 0, 7])
    buf = _adapter_buffer(
        [
            {"name": b"{B}", "if_type": 6, "address": mac},
            {"name": b"{A}", "if_type": 71, "address": mac},
            {"name": None, "if_type": 6, "address": mac},  # no name pointer
            {"name": b"{C}", "if_type": 6, "address": mac, "address_length": 9},  # too long
            {"name": b"{D}", "if_type": 6, "address": mac, "length": 8},  # struct too short
        ]
    )

    rows = windows._walk_adapters(buf, len(buf))

    assert sorted(name for name, _t, _a in rows) == [b"{A}", b"{B}"]


def test_adapter_walk_refuses_pointers_outside_the_buffer() -> None:
    mac = bytes(6)
    outside = 1 << 20
    buf = _adapter_buffer(
        [
            {"name": b"x", "if_type": 6, "address": mac, "name_pointer": outside},
            {"name": b"{A}", "if_type": 6, "address": mac, "next": outside},
        ]
    )
    assert [name for name, _t, _a in windows._walk_adapters(buf, len(buf))] == [b"{A}"]

    unterminated = _adapter_buffer([{"name": b"{A}", "if_type": 6, "address": mac}], size=400)
    base = ctypes.addressof(unterminated)
    ctypes.memset(base + 200, 0x41, 200)  # no NUL from here to the end of the buffer
    node = windows._AdapterPrefix.from_address(base)
    node.AdapterName = base + 200
    assert windows._walk_adapters(unterminated, 400) == []


def test_adapter_walk_honours_a_size_smaller_than_the_buffer() -> None:
    buf = _adapter_buffer([{"name": b"{A}", "if_type": 6, "address": bytes(6)}])
    assert windows._walk_adapters(buf, 4) == []


class _Iphlp:
    def __init__(self, statuses: list[int], fill: Any = None, needed: int = 32 * 1024) -> None:
        remaining = list(statuses)

        def call(family: int, flags: int, reserved: Any, buf: Any, size: Any) -> int:
            status = remaining.pop(0)
            if status == OVERFLOW:
                size._obj.value = needed
            elif status == 0 and fill is not None:
                fill(buf)
            return status

        # A plain function (not a bound method) so the code under test can set argtypes on it.
        self.GetAdaptersAddresses = call


def _install_iphlp(monkeypatch: pytest.MonkeyPatch, fake: _Iphlp) -> None:
    real = ctypes.WinDLL
    monkeypatch.setattr(
        windows.ctypes,
        "WinDLL",
        lambda name, **kw: fake if name == "iphlpapi" else real(name, **kw),
    )


def test_adapter_call_retries_on_buffer_overflow_then_reads(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mac = bytes([2, 0, 0, 0, 0, 9])
    entries = [{"name": b"{A}", "if_type": 6, "address": mac}]
    _install_iphlp(monkeypatch, _Iphlp([OVERFLOW, 0], fill=lambda buf: _layout(buf, entries)))
    assert windows.read_permanent_mac() == mac


def test_adapter_call_refuses_an_absurd_required_size(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_iphlp(monkeypatch, _Iphlp([OVERFLOW], needed=1 << 30))
    with pytest.raises(ReadFailure) as excinfo:
        windows.read_permanent_mac()
    assert _reason(excinfo) is SourceFailure.IO_ERROR


def test_adapter_call_failure_and_exhaustion(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_iphlp(monkeypatch, _Iphlp([ACCESS_DENIED]))
    with pytest.raises(ReadFailure) as denied:
        windows.read_permanent_mac()
    assert _reason(denied) is SourceFailure.PERMISSION_DENIED

    _install_iphlp(monkeypatch, _Iphlp([OVERFLOW, OVERFLOW, OVERFLOW]))
    with pytest.raises(ReadFailure) as exhausted:
        windows.read_permanent_mac()
    assert _reason(exhausted) is SourceFailure.IO_ERROR


# --- MachineGuid --------------------------------------------------------------------------


class _Key:
    def __enter__(self) -> _Key:
        return self

    def __exit__(self, *exc: object) -> None:
        return None


def test_machine_guid_error_mapping(monkeypatch: pytest.MonkeyPatch) -> None:
    for raised, reason in (
        (PermissionError(), SourceFailure.PERMISSION_DENIED),
        (FileNotFoundError(), SourceFailure.MISSING),
        (OSError(1117, "x"), SourceFailure.IO_ERROR),
    ):

        def open_key(*args: Any, error: BaseException = raised) -> Any:
            raise error

        monkeypatch.setattr(windows.winreg, "OpenKey", open_key)
        with pytest.raises(ReadFailure) as excinfo:
            windows.read_machine_guid()
        assert _reason(excinfo) is reason


def test_machine_guid_must_be_a_string_value(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(windows.winreg, "OpenKey", lambda *a: _Key())
    monkeypatch.setattr(windows.winreg, "QueryValueEx", lambda key, name: (b"\x01", 3))
    with pytest.raises(ReadFailure) as excinfo:
        windows.read_machine_guid()
    assert _reason(excinfo) is SourceFailure.MISSING

    monkeypatch.setattr(windows.winreg, "QueryValueEx", lambda key, name: ("abc", 1))
    assert windows.read_machine_guid() == "abc"
