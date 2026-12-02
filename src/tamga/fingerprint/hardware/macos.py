"""macOS reader: ``IOPlatformUUID`` and ``IOPlatformSerialNumber`` through IOKit.

The only module that calls into macOS native code (``ctypes`` against the system
IOKit and CoreFoundation frameworks). It runs no ``ioreg`` process and needs no
root. Every function returns the raw value or raises
:class:`~tamga.fingerprint.hardware.model.ReadFailure`.

Memory hygiene: the C buffer that receives a value is zeroed in a ``finally`` once its bytes
are copied out. The copy is an immutable ``bytes``, which Python cannot wipe.

Embedded NULs are preserved: the string is read with ``CFStringGetBytes`` (which reports how
many bytes it produced) rather than ``CFStringGetCString`` (whose C string would stop at the
first NUL and silently hash only the part before it), so the byte check can reject the value.

Memory safety: every function used has explicit ``argtypes``/``restype`` (a CF
pointer is ``c_void_p``, never the default ``c_int``, so it cannot be truncated),
and every object that was created is released on every path: the matching
dictionary is consumed by ``IOServiceGetMatchingService``, the service by
``IOObjectRelease``, and each CF string and property by ``CFRelease``.
"""

from __future__ import annotations

import ctypes
import functools
import sys

from tamga.fingerprint.hardware.model import ReadFailure, SourceFailure

_IOKIT_PATH = "/System/Library/Frameworks/IOKit.framework/IOKit"
_CF_PATH = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"

_K_CF_STRING_ENCODING_UTF8 = 0x08000100
#: ``kIOMainPortDefault`` is ``MACH_PORT_NULL``.
_MAIN_PORT_DEFAULT = 0
_MAX_PROPERTY_BYTES = 4096

PLATFORM_UUID_KEY = "IOPlatformUUID"
PLATFORM_SERIAL_KEY = "IOPlatformSerialNumber"


class _CFRange(ctypes.Structure):
    """``CFRange``: ``CFIndex location, length`` (``CFIndex`` is a ``long``)."""

    _fields_ = [("location", ctypes.c_long), ("length", ctypes.c_long)]


if sys.platform == "darwin":

    @functools.cache
    def _frameworks() -> tuple[ctypes.CDLL, ctypes.CDLL]:
        # SAFETY: argtypes/restype are declared for every function used below.
        iokit = ctypes.CDLL(_IOKIT_PATH)
        cf = ctypes.CDLL(_CF_PATH)

        iokit.IOServiceMatching.argtypes = [ctypes.c_char_p]
        iokit.IOServiceMatching.restype = ctypes.c_void_p
        iokit.IOServiceGetMatchingService.argtypes = [ctypes.c_uint32, ctypes.c_void_p]
        iokit.IOServiceGetMatchingService.restype = ctypes.c_uint32
        iokit.IORegistryEntryCreateCFProperty.argtypes = [
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint32,
        ]
        iokit.IORegistryEntryCreateCFProperty.restype = ctypes.c_void_p
        iokit.IOObjectRelease.argtypes = [ctypes.c_uint32]
        iokit.IOObjectRelease.restype = ctypes.c_int

        cf.CFStringCreateWithCString.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32]
        cf.CFStringCreateWithCString.restype = ctypes.c_void_p
        cf.CFGetTypeID.argtypes = [ctypes.c_void_p]
        cf.CFGetTypeID.restype = ctypes.c_ulong
        cf.CFStringGetTypeID.argtypes = []
        cf.CFStringGetTypeID.restype = ctypes.c_ulong
        cf.CFStringGetLength.argtypes = [ctypes.c_void_p]
        cf.CFStringGetLength.restype = ctypes.c_long
        cf.CFStringGetBytes.argtypes = [
            ctypes.c_void_p,
            _CFRange,
            ctypes.c_uint32,
            ctypes.c_ubyte,
            ctypes.c_ubyte,
            ctypes.c_void_p,
            ctypes.c_long,
            ctypes.POINTER(ctypes.c_long),
        ]
        cf.CFStringGetBytes.restype = ctypes.c_long
        cf.CFRelease.argtypes = [ctypes.c_void_p]
        cf.CFRelease.restype = None
        return iokit, cf

    def _read_platform_property(key: str) -> bytes:
        try:
            iokit, cf = _frameworks()
        except OSError as exc:
            raise ReadFailure(SourceFailure.IO_ERROR, exc.errno) from exc

        # SAFETY: IOServiceMatching returns a dictionary we own until it is handed to
        # IOServiceGetMatchingService, which consumes it whether or not it succeeds.
        matching = iokit.IOServiceMatching(b"IOPlatformExpertDevice")
        if not matching:
            raise ReadFailure(SourceFailure.IO_ERROR)
        service = iokit.IOServiceGetMatchingService(_MAIN_PORT_DEFAULT, matching)
        if service == 0:
            raise ReadFailure(SourceFailure.MISSING)
        try:
            # SAFETY: the created CFString is released in the finally below.
            cf_key = cf.CFStringCreateWithCString(
                None, key.encode("ascii"), _K_CF_STRING_ENCODING_UTF8
            )
            if not cf_key:
                raise ReadFailure(SourceFailure.IO_ERROR)
            try:
                # SAFETY: `service` is a live io_service_t; the returned property is
                # a +1 reference that is released in the finally below.
                prop = iokit.IORegistryEntryCreateCFProperty(service, cf_key, None, 0)
            finally:
                cf.CFRelease(cf_key)
            if not prop:
                raise ReadFailure(SourceFailure.MISSING)
            try:
                if cf.CFGetTypeID(prop) != cf.CFStringGetTypeID():
                    raise ReadFailure(SourceFailure.MISSING)
                length = cf.CFStringGetLength(prop)
                out = ctypes.create_string_buffer(_MAX_PROPERTY_BYTES)
                used = ctypes.c_long(0)
                try:
                    # SAFETY: `out` holds _MAX_PROPERTY_BYTES bytes and that capacity is passed;
                    # lossByte 0 refuses a character UTF-8 cannot carry (a lone surrogate).
                    converted = cf.CFStringGetBytes(
                        prop,
                        _CFRange(0, length),
                        _K_CF_STRING_ENCODING_UTF8,
                        0,
                        0,
                        out,
                        _MAX_PROPERTY_BYTES,
                        ctypes.byref(used),
                    )
                    if converted != length:
                        raise ReadFailure(SourceFailure.MISSING)
                    return bytes(out.raw[: used.value])
                finally:
                    ctypes.memset(out, 0, ctypes.sizeof(out))
            finally:
                cf.CFRelease(prop)
        finally:
            iokit.IOObjectRelease(service)

else:

    def _read_platform_property(key: str) -> bytes:
        raise ReadFailure(SourceFailure.NOT_ON_THIS_PLATFORM)


def read_platform_uuid() -> bytes:
    """Return the raw ``IOPlatformUUID`` as UTF-8 bytes."""
    return _read_platform_property(PLATFORM_UUID_KEY)


def read_platform_serial() -> bytes:
    """Return the raw ``IOPlatformSerialNumber`` as UTF-8 bytes."""
    return _read_platform_property(PLATFORM_SERIAL_KEY)
