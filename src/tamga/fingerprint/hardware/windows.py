"""Windows readers: SMBIOS firmware table, boot-disk serial, adapter MAC, MachineGuid.

This is the only module that calls into Windows native code (``ctypes`` and
``winreg``, both standard library). It spawns no process, uses no WMI and needs
no administrator rights. Every function returns the raw value or raises
:class:`~tamga.fingerprint.hardware.model.ReadFailure`; normalisation and
placeholder rejection happen in the callers.

Nothing here runs at import time except defining names, so the module imports on
every OS and the pure buffer parsers can be tested anywhere. The native calls
sit behind ``sys.platform == "win32"``. They have run on GitHub's ``windows-latest``
runner under Python 3.12 only (see the CI ``smoke`` job); other Windows versions and
Python versions are not verified. System DLLs are loaded by their full System32 path.

Memory hygiene: every ``ctypes`` buffer that held a raw value is zeroed in a
``finally`` once its bytes are copied out. The copies are immutable ``bytes``,
which Python cannot wipe; they live only until the caller has hashed them.

Memory safety: every native call passes an explicit ``argtypes``/``restype``
(so a 64-bit handle is never truncated to ``int``), every output buffer is a
``ctypes`` array whose size is passed to the call, and every offset or pointer
read from a returned buffer is bounds-checked against the buffer before it is
followed. No handle is left open: each is closed in a ``finally``.
"""

from __future__ import annotations

import ctypes
import os
import struct
import sys

from tamga.fingerprint.hardware.model import ReadFailure, SourceFailure

#: ``'RSMB'`` as the multi-character constant ``GetSystemFirmwareTable`` expects.
_RSMB_SIGNATURE = 0x52534D42

_ERROR_ACCESS_DENIED = 5
_ERROR_BUFFER_OVERFLOW = 111
#: ``GetAdaptersAddresses`` answers this when the machine has no adapter at all.
_ERROR_NO_DATA = 232
_ERROR_MORE_DATA = 234
_ERROR_FILE_NOT_FOUND = 2
_ERROR_PATH_NOT_FOUND = 3

#: Upper bounds so a misbehaving driver cannot make a loop or an allocation unbounded.
_MAX_FIRMWARE_TABLE_BYTES = 4 * 1024 * 1024
_MAX_ADAPTER_BUFFER_BYTES = 4 * 1024 * 1024
_MAX_ADAPTERS = 4096
_MAX_DISK_EXTENTS = 1024
_MAX_STORAGE_DESCRIPTOR_BYTES = 64 * 1024
_MAX_REGISTRY_VALUE_BYTES = 64 * 1024
#: An adapter name is a GUID string (about 40 bytes); this bounds the scan for its NUL.
_MAX_ADAPTER_NAME_BYTES = 256
_REG_SZ = 1

_IF_TYPE_ETHERNET = 6
_IF_TYPE_IEEE80211 = 71
_MAC_LENGTH = 6
_ZERO_MAC = bytes(6)
_BROADCAST_MAC = b"\xff" * 6

_IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS = 0x00560000
_IOCTL_STORAGE_QUERY_PROPERTY = 0x002D1400

# DISK_EXTENT is { DWORD DiskNumber; <4 pad>; LARGE_INTEGER StartingOffset; LARGE_INTEGER
# ExtentLength } = 24 bytes; VOLUME_DISK_EXTENTS is { DWORD NumberOfDiskExtents; <4 pad>;
# DISK_EXTENT Extents[]; }.
_EXTENTS_HEADER_BYTES = 8
_DISK_EXTENT_BYTES = 24

# STORAGE_DEVICE_DESCRIPTOR header is 36 bytes: Size at 4, SerialNumberOffset at 24.
_DESCRIPTOR_MIN_BYTES = 36
_DESCRIPTOR_SIZE_OFFSET = 4
_DESCRIPTOR_SERIAL_OFFSET = 24


def parse_disk_extents(buf: bytes) -> int:
    """Return the lowest disk number in a ``VOLUME_DISK_EXTENTS`` buffer.

    Raises:
        ReadFailure: ``missing`` for a buffer that is too short for what it
            claims, or that lists no extent.
    """
    if len(buf) < _EXTENTS_HEADER_BYTES:
        raise ReadFailure(SourceFailure.MISSING)
    (count,) = struct.unpack_from("<I", buf, 0)
    if count == 0:
        raise ReadFailure(SourceFailure.MISSING)
    # Python integers do not overflow, so this bound is exact for any 32-bit count.
    if _EXTENTS_HEADER_BYTES + count * _DISK_EXTENT_BYTES > len(buf):
        raise ReadFailure(SourceFailure.MISSING)
    disk_numbers: list[int] = [
        int(struct.unpack_from("<I", buf, _EXTENTS_HEADER_BYTES + index * _DISK_EXTENT_BYTES)[0])
        for index in range(count)
    ]
    return min(disk_numbers)


def parse_storage_descriptor_serial(buf: bytes) -> bytes:
    """Return the raw serial bytes of a ``STORAGE_DEVICE_DESCRIPTOR`` buffer.

    The string is NUL-terminated at ``SerialNumberOffset``. Bytes are returned
    exactly as the driver gave them: some ATA drivers swap each byte pair and
    the contract forbids guessing it back.

    Raises:
        ReadFailure: ``missing`` when the offset is zero, outside the buffer or
            the string is unterminated; never an exception from a bad offset.
    """
    if len(buf) < _DESCRIPTOR_MIN_BYTES:
        raise ReadFailure(SourceFailure.MISSING)
    (offset,) = struct.unpack_from("<I", buf, _DESCRIPTOR_SERIAL_OFFSET)
    if offset < _DESCRIPTOR_MIN_BYTES or offset >= len(buf):
        raise ReadFailure(SourceFailure.MISSING)
    end = buf.find(b"\x00", offset)
    if end == -1:
        raise ReadFailure(SourceFailure.MISSING)
    return buf[offset:end]


def descriptor_total_size(header: bytes) -> int:
    """Return the ``Size`` field of a descriptor header, bounded for allocation."""
    if len(header) < _DESCRIPTOR_SIZE_OFFSET + 4:
        raise ReadFailure(SourceFailure.MISSING)
    (size,) = struct.unpack_from("<I", header, _DESCRIPTOR_SIZE_OFFSET)
    if size > _MAX_STORAGE_DESCRIPTOR_BYTES:
        raise ReadFailure(SourceFailure.IO_ERROR)
    return int(size)


def pick_adapter_mac(adapters: list[tuple[bytes, int, bytes]]) -> bytes:
    """Choose the permanent MAC from ``(adapter_name, if_type, physical_address)`` rows.

    Keeps Ethernet and IEEE 802.11 adapters with a six-byte address that is
    neither all-zero nor broadcast, and takes the one whose ``AdapterName`` (a
    GUID string) sorts first bytewise. The interface index is deliberately not
    used: it is not stable across reboots. Virtual Ethernet adapters (Hyper-V,
    VMware, TAP) report the same type and may be chosen; the source is
    ``hardware-weak`` by design.

    Raises:
        ReadFailure: ``missing`` when no adapter qualifies.
    """
    eligible = sorted(
        (name, address)
        for name, if_type, address in adapters
        if if_type in (_IF_TYPE_ETHERNET, _IF_TYPE_IEEE80211)
        and len(address) == _MAC_LENGTH
        and address not in (_ZERO_MAC, _BROADCAST_MAC)
    )
    if not eligible:
        raise ReadFailure(SourceFailure.MISSING)
    return eligible[0][1]


def decode_reg_sz(raw: bytes) -> bytes:
    """Turn the raw bytes of a ``REG_SZ`` value into UTF-8 bytes for the byte-wise checks.

    Registry strings are UTF-16LE with one terminating NUL. Only that one NUL is
    removed: an embedded NUL is kept so the caller's byte check rejects the value
    (``missing``), instead of an OS call silently truncating it to the part before
    the NUL. A lone surrogate becomes non-ASCII bytes (also ``missing``), and an
    odd trailing byte is dropped. This never raises.
    """
    text = raw[: len(raw) - (len(raw) % 2)].decode("utf-16-le", errors="surrogatepass")
    if text.endswith("\x00"):
        text = text[:-1]
    return text.encode("utf-8", errors="surrogatepass")


def _failure_from_win_error(code: int) -> ReadFailure:
    if code == _ERROR_ACCESS_DENIED:
        return ReadFailure(SourceFailure.PERMISSION_DENIED)
    if code in (_ERROR_FILE_NOT_FOUND, _ERROR_PATH_NOT_FOUND):
        return ReadFailure(SourceFailure.MISSING)
    return ReadFailure(SourceFailure.IO_ERROR, code)


if sys.platform == "win32":
    import ctypes.wintypes as wt
    import winreg
    from typing import Any

    _GENERIC_NONE = 0
    _FILE_SHARE_READ_WRITE = 0x00000003
    _OPEN_EXISTING = 3
    _INVALID_HANDLE_VALUE = wt.HANDLE(-1).value
    # GAA_FLAG_SKIP_ANYCAST | SKIP_MULTICAST | SKIP_DNS_SERVER (0x0E). Never SKIP_UNICAST
    # or INCLUDE_ALL_INTERFACES: the contract names the exact flags.
    _GAA_FLAGS = 0x0002 | 0x0004 | 0x0008

    class _AdapterPrefix(ctypes.Structure):
        # The leading fields of IP_ADAPTER_ADDRESSES_LH, which are the same on every
        # Windows version this SDK supports; later fields vary and are never read.
        _fields_ = [
            ("Length", ctypes.c_uint32),
            ("IfIndex", ctypes.c_uint32),
            ("Next", ctypes.c_void_p),
            ("AdapterName", ctypes.c_void_p),
            ("FirstUnicastAddress", ctypes.c_void_p),
            ("FirstAnycastAddress", ctypes.c_void_p),
            ("FirstMulticastAddress", ctypes.c_void_p),
            ("FirstDnsServerAddress", ctypes.c_void_p),
            ("DnsSuffix", ctypes.c_void_p),
            ("Description", ctypes.c_void_p),
            ("FriendlyName", ctypes.c_void_p),
            ("PhysicalAddress", ctypes.c_ubyte * 8),
            ("PhysicalAddressLength", ctypes.c_uint32),
            ("Flags", ctypes.c_uint32),
            ("Mtu", ctypes.c_uint32),
            ("IfType", ctypes.c_uint32),
            ("OperStatus", ctypes.c_uint32),
        ]

    def _kernel32() -> ctypes.WinDLL:
        # SAFETY: argtypes/restype are declared for every function used, so handles
        # and sizes cross the boundary at their real width.
        dll = ctypes.WinDLL("kernel32", use_last_error=True)
        dll.GetSystemFirmwareTable.argtypes = [wt.DWORD, wt.DWORD, ctypes.c_void_p, wt.DWORD]
        dll.GetSystemFirmwareTable.restype = wt.UINT
        dll.GetSystemWindowsDirectoryW.argtypes = [wt.LPWSTR, wt.UINT]
        dll.GetSystemWindowsDirectoryW.restype = wt.UINT
        dll.CreateFileW.argtypes = [
            wt.LPCWSTR,
            wt.DWORD,
            wt.DWORD,
            ctypes.c_void_p,
            wt.DWORD,
            wt.DWORD,
            wt.HANDLE,
        ]
        dll.CreateFileW.restype = wt.HANDLE
        dll.DeviceIoControl.argtypes = [
            wt.HANDLE,
            wt.DWORD,
            ctypes.c_void_p,
            wt.DWORD,
            ctypes.c_void_p,
            wt.DWORD,
            ctypes.POINTER(wt.DWORD),
            ctypes.c_void_p,
        ]
        dll.DeviceIoControl.restype = wt.BOOL
        dll.CloseHandle.argtypes = [wt.HANDLE]
        dll.CloseHandle.restype = wt.BOOL
        dll.GetSystemDirectoryW.argtypes = [wt.LPWSTR, wt.UINT]
        dll.GetSystemDirectoryW.restype = wt.UINT
        return dll

    def _wipe(buffer: Any) -> None:
        """Zero a ``ctypes`` buffer that held a raw value (best effort; see the module doc)."""
        ctypes.memset(buffer, 0, ctypes.sizeof(buffer))

    def _system_dll(name: str) -> ctypes.WinDLL:
        """Load a System32 DLL by its full path, never through a search path."""
        kernel32 = _kernel32()
        buf = ctypes.create_unicode_buffer(260)
        length = kernel32.GetSystemDirectoryW(buf, 260)
        if length == 0 or length >= 260:
            raise ReadFailure(SourceFailure.IO_ERROR, ctypes.get_last_error() or None)
        return ctypes.WinDLL(os.path.join(buf.value, name + ".dll"), use_last_error=True)

    def read_smbios_raw() -> bytes:
        """Return the raw ``RawSMBIOSData`` blob (8-byte header plus the table)."""
        kernel32 = _kernel32()
        # SAFETY: first call passes a NULL buffer of size 0 and returns the needed size.
        size = kernel32.GetSystemFirmwareTable(_RSMB_SIGNATURE, 0, None, 0)
        if size == 0:
            raise _failure_from_win_error(ctypes.get_last_error())
        if size > _MAX_FIRMWARE_TABLE_BYTES:
            raise ReadFailure(SourceFailure.IO_ERROR)
        buf = ctypes.create_string_buffer(size)
        try:
            # SAFETY: `buf` is `size` bytes and `size` is passed as the capacity.
            written = kernel32.GetSystemFirmwareTable(_RSMB_SIGNATURE, 0, buf, size)
            if written == 0:
                raise _failure_from_win_error(ctypes.get_last_error())
            if written > size:
                # The table grew between the two calls: the buffer holds nothing usable.
                raise ReadFailure(SourceFailure.IO_ERROR)
            return buf.raw[:written]
        finally:
            _wipe(buf)

    def _open_device(kernel32: ctypes.WinDLL, path: str) -> int:
        # SAFETY: `path` is a NUL-terminated wide string kept alive for the call;
        # access 0 means no data access, so no administrator right is needed.
        handle = kernel32.CreateFileW(
            path, _GENERIC_NONE, _FILE_SHARE_READ_WRITE, None, _OPEN_EXISTING, 0, None
        )
        if handle is None or handle == _INVALID_HANDLE_VALUE:
            raise _failure_from_win_error(ctypes.get_last_error())
        return int(handle)

    def _ioctl(
        kernel32: ctypes.WinDLL, handle: int, code: int, in_buf: bytes | None, out_size: int
    ) -> tuple[bool, int, bytes]:
        """Run ``DeviceIoControl``; return ``(ok, last_error, output_bytes)``."""
        out = ctypes.create_string_buffer(out_size)
        returned = wt.DWORD(0)
        in_ptr = ctypes.create_string_buffer(in_buf, len(in_buf)) if in_buf is not None else None
        # SAFETY: `in_ptr` and `out` are live ctypes buffers whose sizes are passed
        # alongside; `returned` receives the number of valid output bytes.
        ok = kernel32.DeviceIoControl(
            handle,
            code,
            in_ptr,
            len(in_buf) if in_buf is not None else 0,
            out,
            out_size,
            ctypes.byref(returned),
            None,
        )
        error = ctypes.get_last_error() if not ok else 0
        data = out.raw[: min(returned.value, out_size)]
        _wipe(out)
        return bool(ok), error, data

    def _system_drive_device(kernel32: ctypes.WinDLL) -> str:
        # SAFETY: the buffer holds 260 wide characters and that capacity is passed.
        buf = ctypes.create_unicode_buffer(260)
        length = kernel32.GetSystemWindowsDirectoryW(buf, 260)
        if length < 2 or length >= 260 or buf.value[1] != ":":
            raise ReadFailure(SourceFailure.MISSING)
        return "\\\\.\\" + buf.value[:2]

    def read_boot_disk_serial() -> bytes:
        """Return the raw serial bytes of the physical disk that holds the system drive."""
        kernel32 = _kernel32()
        volume = _open_device(kernel32, _system_drive_device(kernel32))
        try:
            capacity = _EXTENTS_HEADER_BYTES + _DISK_EXTENT_BYTES
            for _ in range(2):
                ok, error, data = _ioctl(
                    kernel32, volume, _IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, None, capacity
                )
                if ok:
                    break
                if error != _ERROR_MORE_DATA or len(data) < 4:
                    raise _failure_from_win_error(error)
                (count,) = struct.unpack_from("<I", data, 0)
                if count == 0 or count > _MAX_DISK_EXTENTS:
                    raise ReadFailure(SourceFailure.MISSING)
                capacity = _EXTENTS_HEADER_BYTES + count * _DISK_EXTENT_BYTES
            else:
                raise ReadFailure(SourceFailure.IO_ERROR)
            disk_number = parse_disk_extents(data)
        finally:
            kernel32.CloseHandle(volume)

        disk = _open_device(kernel32, f"\\\\.\\PhysicalDrive{disk_number}")
        try:
            # STORAGE_PROPERTY_QUERY { PropertyId = StorageDeviceProperty (0),
            # QueryType = PropertyStandardQuery (0), AdditionalParameters[1] }.
            query = struct.pack("<IIB3x", 0, 0, 0)
            ok, error, header = _ioctl(
                kernel32, disk, _IOCTL_STORAGE_QUERY_PROPERTY, query, _DESCRIPTOR_MIN_BYTES
            )
            if not ok and error != _ERROR_MORE_DATA:
                raise _failure_from_win_error(error)
            total = max(descriptor_total_size(header), _DESCRIPTOR_MIN_BYTES)
            ok, error, data = _ioctl(kernel32, disk, _IOCTL_STORAGE_QUERY_PROPERTY, query, total)
            if not ok:
                raise _failure_from_win_error(error)
        finally:
            kernel32.CloseHandle(disk)
        return parse_storage_descriptor_serial(data)

    def read_permanent_mac() -> bytes:
        """Return the MAC bytes of the adapter that sorts first by ``AdapterName``."""
        iphlpapi = _system_dll("iphlpapi")
        iphlpapi.GetAdaptersAddresses.argtypes = [
            wt.ULONG,
            wt.ULONG,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.POINTER(wt.ULONG),
        ]
        iphlpapi.GetAdaptersAddresses.restype = wt.ULONG
        size = wt.ULONG(16 * 1024)
        for _ in range(3):
            buf = ctypes.create_string_buffer(size.value)
            try:
                # SAFETY: `buf` is `size` bytes and `size` is passed by reference; on
                # ERROR_BUFFER_OVERFLOW the call writes the needed size back into it.
                status = iphlpapi.GetAdaptersAddresses(0, _GAA_FLAGS, None, buf, ctypes.byref(size))
                if status == 0:
                    return pick_adapter_mac(_walk_adapters(buf, size.value))
                if status == _ERROR_NO_DATA:
                    # No adapter at all is "no eligible adapter", i.e. missing, not an I/O error.
                    return pick_adapter_mac([])
                if status != _ERROR_BUFFER_OVERFLOW or size.value > _MAX_ADAPTER_BUFFER_BYTES:
                    raise _failure_from_win_error(status)
            finally:
                _wipe(buf)
        raise ReadFailure(SourceFailure.IO_ERROR)

    def _walk_adapters(
        buf: ctypes.Array[ctypes.c_char], size: int
    ) -> list[tuple[bytes, int, bytes]]:
        """Follow the ``Next`` chain, validating every pointer against ``buf`` first."""
        base = ctypes.addressof(buf)
        end = base + min(size, len(buf))
        prefix_size = ctypes.sizeof(_AdapterPrefix)
        rows: list[tuple[bytes, int, bytes]] = []
        node = base
        for _ in range(_MAX_ADAPTERS):
            if node < base or node + prefix_size > end:
                break
            entry = _AdapterPrefix.from_address(node)
            name_ptr = entry.AdapterName
            length = entry.PhysicalAddressLength
            if entry.Length >= prefix_size and name_ptr is not None and length <= 8:
                name = _read_cstring(name_ptr, base, end)
                if name is not None:
                    rows.append((name, entry.IfType, bytes(entry.PhysicalAddress[:length])))
            if not entry.Next:
                break
            node = entry.Next
        return rows

    def _read_cstring(pointer: int, base: int, end: int) -> bytes | None:
        if pointer < base or pointer >= end:
            return None
        # SAFETY: [pointer, pointer + n) lies inside the buffer the OS filled; the scan is
        # capped at the length of a GUID string instead of copying the rest of the buffer.
        window = ctypes.string_at(pointer, min(end - pointer, _MAX_ADAPTER_NAME_BYTES))
        terminator = window.find(b"\x00")
        return window[:terminator] if terminator != -1 else None

    def _query_registry_value(key_handle: int, name: str) -> tuple[int, bytes]:
        """Read a registry value's type and raw bytes, so an embedded NUL is not truncated away."""
        advapi32 = _system_dll("advapi32")
        advapi32.RegQueryValueExW.argtypes = [
            ctypes.c_void_p,
            wt.LPCWSTR,
            ctypes.c_void_p,
            ctypes.POINTER(wt.DWORD),
            ctypes.c_void_p,
            ctypes.POINTER(wt.DWORD),
        ]
        advapi32.RegQueryValueExW.restype = wt.LONG
        kind = wt.DWORD(0)
        size = wt.DWORD(0)
        # SAFETY: a NULL data pointer asks only for the type and the size in bytes.
        status = advapi32.RegQueryValueExW(
            key_handle, name, None, ctypes.byref(kind), None, ctypes.byref(size)
        )
        if status != 0:
            raise _failure_from_win_error(status)
        if size.value > _MAX_REGISTRY_VALUE_BYTES:
            raise ReadFailure(SourceFailure.IO_ERROR)
        buf = ctypes.create_string_buffer(max(size.value, 1))
        try:
            # SAFETY: `buf` holds at least `size` bytes and `size` is passed as its capacity.
            status = advapi32.RegQueryValueExW(
                key_handle, name, None, ctypes.byref(kind), buf, ctypes.byref(size)
            )
            if status != 0:
                raise _failure_from_win_error(status)
            return int(kind.value), buf.raw[: size.value]
        finally:
            _wipe(buf)

    def read_machine_guid() -> bytes:
        r"""Return ``HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`` (64-bit view) as UTF-8."""
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Cryptography",
                0,
                winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
            ) as key:
                kind, raw = _query_registry_value(int(key), "MachineGuid")
        except PermissionError as exc:
            raise ReadFailure(SourceFailure.PERMISSION_DENIED) from exc
        except FileNotFoundError as exc:
            raise ReadFailure(SourceFailure.MISSING) from exc
        except OSError as exc:
            raise ReadFailure(SourceFailure.IO_ERROR, getattr(exc, "winerror", None)) from exc
        if kind != _REG_SZ:
            raise ReadFailure(SourceFailure.MISSING)
        return decode_reg_sz(raw)

else:

    def _not_windows() -> ReadFailure:
        return ReadFailure(SourceFailure.NOT_ON_THIS_PLATFORM)

    def read_smbios_raw() -> bytes:
        """Not available off Windows."""
        raise _not_windows()

    def read_boot_disk_serial() -> bytes:
        """Not available off Windows."""
        raise _not_windows()

    def read_permanent_mac() -> bytes:
        """Not available off Windows."""
        raise _not_windows()

    def read_machine_guid() -> bytes:
        """Not available off Windows."""
        raise _not_windows()
