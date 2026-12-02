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
import traceback
from types import SimpleNamespace
from typing import Any

import pytest

from tamga.fingerprint.hardware import readers, windows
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


def _firmware_fake(
    sizes: list[int], payload: bytes = b"", captured: list[Any] | None = None
) -> Any:
    calls = iter(sizes)

    def call(signature: int, table_id: int, buf: Any, size: int) -> int:
        result = next(calls)
        if buf is not None:
            if captured is not None:
                captured.append(buf)
            if payload:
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


def test_smbios_table_that_grew_between_the_calls_is_an_io_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The second call answers with a larger size: the buffer holds nothing usable, and the
    # reader must not hand back a zero-filled table as if it were SMBIOS.
    monkeypatch.setattr(windows, "_kernel32", lambda: _firmware_fake([16, 32]))
    with pytest.raises(ReadFailure) as excinfo:
        windows.read_smbios_raw()
    assert _reason(excinfo) is SourceFailure.IO_ERROR


def test_smbios_buffer_is_zeroed_after_the_bytes_are_copied(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: list[Any] = []
    monkeypatch.setattr(windows, "_kernel32", lambda: _firmware_fake([8, 8], b"SECRET-8", captured))

    assert windows.read_smbios_raw() == b"SECRET-8"

    (buf,) = captured
    assert buf.raw == bytes(8)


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
        self.outs: list[Any] = []
        self._error = 0

    def GetSystemWindowsDirectoryW(self, buf: Any, size: int) -> int:
        buf.value = self.windir
        return len(self.windir)

    def CreateFileW(self, path: str, *rest: Any) -> int | None:
        self.opened.append(path)
        return self.handles.pop(0) if self.handles else None

    def CloseHandle(self, handle: int) -> int:
        self.closed.append(handle)
        return 1

    def DeviceIoControl(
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
        self.outs.append(out)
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
    monkeypatch.setattr(windows, "_system_dll", lambda name: fake)


def test_adapter_call_retries_on_buffer_overflow_then_reads(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mac = bytes([2, 0, 0, 0, 0, 9])
    entries = [{"name": b"{A}", "if_type": 6, "address": mac}]
    _install_iphlp(monkeypatch, _Iphlp([OVERFLOW, 0], fill=lambda buf: _layout(buf, entries)))
    assert windows.read_permanent_mac() == mac


def test_no_adapter_at_all_is_missing_not_an_io_error(monkeypatch: pytest.MonkeyPatch) -> None:
    # ERROR_NO_DATA (232) is what Windows answers on a machine with no adapter.
    _install_iphlp(monkeypatch, _Iphlp([232]))
    with pytest.raises(ReadFailure) as excinfo:
        windows.read_permanent_mac()
    assert _reason(excinfo) is SourceFailure.MISSING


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

    def __int__(self) -> int:
        return 77


def _guid(monkeypatch: pytest.MonkeyPatch, kind: int, text: str | bytes) -> None:
    raw = text.encode("utf-16-le") if isinstance(text, str) else text
    monkeypatch.setattr(windows.winreg, "OpenKey", lambda *a: _Key())
    monkeypatch.setattr(windows, "_query_registry_value", lambda handle, name: (kind, raw))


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
    _guid(monkeypatch, 3, b"\x01")  # REG_BINARY
    with pytest.raises(ReadFailure) as excinfo:
        windows.read_machine_guid()
    assert _reason(excinfo) is SourceFailure.MISSING

    _guid(monkeypatch, 1, "abc\x00")
    assert windows.read_machine_guid() == b"abc"


def test_machine_guid_with_an_embedded_nul_is_missing_not_truncated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _guid(monkeypatch, 1, "abc\x00def\x00")
    with pytest.raises(ReadFailure) as excinfo:
        readers.windows_reader()("os-machine-id")
    assert _reason(excinfo) is SourceFailure.MISSING


def test_machine_guid_with_a_lone_surrogate_is_missing_not_a_unicode_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _guid(monkeypatch, 1, b"a\x00\x00\xd8\x00\x00")
    with pytest.raises(ReadFailure) as excinfo:
        readers.windows_reader()("os-machine-id")
    assert _reason(excinfo) is SourceFailure.MISSING


class _Advapi:
    def __init__(self, statuses: list[int], kind: int = 1, data: bytes = b"") -> None:
        remaining = list(statuses)
        self.buffers: list[Any] = []

        def call(handle: int, name: str, reserved: Any, kind_ref: Any, buf: Any, size: Any) -> int:
            status = remaining.pop(0)
            if status:
                return status
            kind_ref._obj.value = kind
            if buf is None:
                size._obj.value = len(data)
            else:
                self.buffers.append(buf)
                ctypes.memmove(buf, data, len(data))
                size._obj.value = len(data)
            return 0

        self.RegQueryValueExW = call


def test_registry_value_query_returns_type_and_bytes_and_wipes_its_buffer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = _Advapi([0, 0], kind=1, data=b"S\x00E\x00C\x00")
    monkeypatch.setattr(windows, "_system_dll", lambda name: fake)

    assert windows._query_registry_value(5, "MachineGuid") == (1, b"S\x00E\x00C\x00")

    (buf,) = fake.buffers
    assert buf.raw == bytes(len(buf.raw))


@pytest.mark.parametrize(
    ("statuses", "reason"),
    [
        ([2], SourceFailure.MISSING),
        ([5], SourceFailure.PERMISSION_DENIED),
        ([0, 1117], SourceFailure.IO_ERROR),
    ],
)
def test_registry_value_query_failures(
    monkeypatch: pytest.MonkeyPatch, statuses: list[int], reason: SourceFailure
) -> None:
    monkeypatch.setattr(windows, "_system_dll", lambda name: _Advapi(statuses))
    with pytest.raises(ReadFailure) as excinfo:
        windows._query_registry_value(5, "MachineGuid")
    assert _reason(excinfo) is reason


def test_registry_value_query_refuses_an_absurd_size(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        windows,
        "_system_dll",
        lambda name: _Advapi([0], data=bytes(windows._MAX_REGISTRY_VALUE_BYTES + 2)),
    )
    with pytest.raises(ReadFailure) as excinfo:
        windows._query_registry_value(5, "MachineGuid")
    assert _reason(excinfo) is SourceFailure.IO_ERROR


# --- system DLL loading, buffer hygiene, redaction ----------------------------------------


def test_system_dlls_are_loaded_by_full_system32_path(monkeypatch: pytest.MonkeyPatch) -> None:
    loaded: list[str] = []

    def system_directory(buf: Any, size: int) -> int:
        buf.value = "C:\\Windows\\System32"
        return len(buf.value)

    monkeypatch.setattr(
        windows, "_kernel32", lambda: SimpleNamespace(GetSystemDirectoryW=system_directory)
    )
    monkeypatch.setattr(windows.ctypes, "WinDLL", lambda path, **kw: loaded.append(path) or "dll")

    assert windows._system_dll("iphlpapi") == "dll"
    assert loaded == ["C:\\Windows\\System32\\iphlpapi.dll"]


def test_a_system_directory_that_cannot_be_read_is_an_io_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        windows, "_kernel32", lambda: SimpleNamespace(GetSystemDirectoryW=lambda buf, size: 0)
    )
    _last_error(monkeypatch, 1117)
    with pytest.raises(ReadFailure) as excinfo:
        windows._system_dll("iphlpapi")
    assert _reason(excinfo) is SourceFailure.IO_ERROR


def test_ioctl_output_buffers_are_zeroed_after_the_bytes_are_copied(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    disk = _Disk(
        volume=[(True, 0, _extents(0))],
        storage=[(True, 0, _descriptor(b"SECRET-SN")[:36]), (True, 0, _descriptor(b"SECRET-SN"))],
    )
    _install(monkeypatch, disk)

    assert windows.read_boot_disk_serial() == b"SECRET-SN"

    assert disk.outs
    for out in disk.outs:
        assert out.raw == bytes(len(out.raw))


def test_failures_never_carry_the_raw_value(monkeypatch: pytest.MonkeyPatch) -> None:
    # A serial with a control byte is unusable; neither the exception, its chain nor its
    # traceback text may repeat it.
    secret = b"SECRET-DISK-7"
    disk = _Disk(
        volume=[(True, 0, _extents(0))],
        storage=[
            (True, 0, _descriptor(secret + b"\x01")[:36]),
            (True, 0, _descriptor(secret + b"\x01")),
        ],
    )
    _install(monkeypatch, disk)
    with pytest.raises(ReadFailure) as excinfo:
        readers.windows_reader()("boot-disk-serial")

    rendered = "".join(traceback.format_exception(excinfo.value))
    rendered += repr(excinfo.value) + str(excinfo.value)
    assert secret.decode() not in rendered
    assert excinfo.value.reason is SourceFailure.MISSING

    _guid(monkeypatch, 1, "SECRET-GUID-9\x01")
    with pytest.raises(ReadFailure) as guid_error:
        readers.windows_reader()("os-machine-id")
    text = "".join(traceback.format_exception(guid_error.value)) + repr(guid_error.value)
    assert "SECRET-GUID-9" not in text


# --- the real OS ------------------------------------------------------------------------


def _print_diag(message: str) -> None:
    # Numbers and reason codes only, never a value: CI logs show which step of the boot-disk
    # query a runner answers (pytest -rP).
    print(f"hwfp-diag {message}")


def test_boot_drive_queries_succeed_on_this_machine() -> None:
    """Step by step, so a ``missing`` serial can be attributed to one step."""
    kernel32 = windows._kernel32()
    volume = windows._open_device(kernel32, windows._system_drive_device(kernel32))
    try:
        ok, error, extents = windows._ioctl(
            kernel32, volume, windows._IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, None, 8 + 24
        )
    finally:
        kernel32.CloseHandle(volume)
    _print_diag(f"extents ok={ok} error={error} bytes={len(extents)}")
    assert ok or error == MORE_DATA
    number = windows.parse_disk_extents(extents)

    disk = windows._open_device(kernel32, f"\\\\.\\PhysicalDrive{number}")
    try:
        query = struct.pack("<IIB3x", 0, 0, 0)
        ok, error, header = windows._ioctl(
            kernel32, disk, windows._IOCTL_STORAGE_QUERY_PROPERTY, query, 36
        )
        size = windows.descriptor_total_size(header)
        ok2, error2, data = windows._ioctl(
            kernel32, disk, windows._IOCTL_STORAGE_QUERY_PROPERTY, query, max(size, 36)
        )
    finally:
        kernel32.CloseHandle(disk)
    offset = struct.unpack_from("<I", data, 24)[0] if len(data) >= 28 else -1
    bus = struct.unpack_from("<I", data, 28)[0] if len(data) >= 32 else -1
    _print_diag(
        f"descriptor header_ok={ok} header_error={error} size={size} "
        f"data_ok={ok2} data_error={error2} bytes={len(data)} serial_offset={offset} bus_type={bus}"
    )
    assert ok or error == MORE_DATA
    assert ok2, "the descriptor query itself must succeed on a disk that exists"
    assert size >= 36
    assert len(data) >= 36


def test_adapter_prefix_matches_the_documented_win32_layout() -> None:
    """Offsets from the Win32 ``IP_ADAPTER_ADDRESSES_LH`` documentation, not from this code."""
    if ctypes.sizeof(ctypes.c_void_p) != 8:
        pytest.skip("the literal offsets below are the 64-bit layout")
    prefix = windows._AdapterPrefix
    assert prefix.Length.offset == 0
    assert prefix.IfIndex.offset == 4
    assert prefix.Next.offset == 8
    assert prefix.AdapterName.offset == 16
    assert prefix.FriendlyName.offset == 72
    assert prefix.PhysicalAddress.offset == 80
    assert prefix.PhysicalAddressLength.offset == 88
    assert prefix.IfType.offset == 100

    raw = bytearray(256)
    struct.pack_into("<II", raw, 0, 112, 7)  # Length, IfIndex
    struct.pack_into("<Q", raw, 8, 0)  # Next
    name_at = 160
    raw[name_at : name_at + 4] = b"{G}\x00"
    buf = ctypes.create_string_buffer(bytes(raw), len(raw) + 1)
    struct.pack_into("<Q", buf, 16, ctypes.addressof(buf) + name_at)  # AdapterName
    buf[80:86] = bytes([2, 0, 0, 0, 0, 5])  # PhysicalAddress
    struct.pack_into("<I", buf, 88, 6)  # PhysicalAddressLength
    struct.pack_into("<I", buf, 100, 6)  # IfType = Ethernet

    assert windows._walk_adapters(buf, len(buf)) == [(b"{G}", 6, bytes([2, 0, 0, 0, 0, 5]))]
