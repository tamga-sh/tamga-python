"""The Detector: namespace check, pin check, then reads in order (contract 3.2, 3.7, 3.8).

``run_detection`` is the pure core, over a platform description and a reader; the
public ``detect`` and ``Detector`` bind it to the real platform. The namespace is
validated first and the pin second, both before any read, and either error wins
over ``NoUsableSource``.
"""

from __future__ import annotations

import sys
from collections.abc import Sequence
from dataclasses import dataclass
from uuid import UUID

from tamga.fingerprint.hardware import readers
from tamga.fingerprint.hardware.model import (
    HardwareFingerprint,
    InvalidOptionsError,
    NoUsableSourceError,
    ReadFailure,
    Source,
    SourceAttempt,
    SourceFailure,
)
from tamga.fingerprint.hardware.namespace import hash_value, validate_namespace
from tamga.fingerprint.hardware.readers import Reader

_S = Source
_WINDOWS_SERIAL_CHAIN = ("smbios-system-serial", "smbios-board-serial")


@dataclass(frozen=True)
class PlatformSpec:
    """What one platform implements and the order tried by default.

    ``default_order`` includes ``os-machine-id`` where the contract lists it; it is
    dropped unless the caller opts in.
    """

    name: str
    implemented: frozenset[Source]
    default_order: tuple[Source, ...]


_PLATFORMS: dict[str, PlatformSpec] = {
    spec.name: spec
    for spec in (
        PlatformSpec(
            "windows",
            frozenset(
                {
                    _S.SMBIOS_SYSTEM_UUID,
                    _S.SMBIOS_SERIAL,
                    _S.BOOT_DISK_SERIAL,
                    _S.PERMANENT_MAC,
                    _S.OS_MACHINE_ID,
                }
            ),
            (
                _S.SMBIOS_SYSTEM_UUID,
                _S.SMBIOS_SERIAL,
                _S.BOOT_DISK_SERIAL,
                _S.PERMANENT_MAC,
                _S.OS_MACHINE_ID,
            ),
        ),
        PlatformSpec(
            "macos",
            frozenset({_S.PLATFORM_UUID, _S.SMBIOS_SERIAL}),
            (_S.PLATFORM_UUID, _S.SMBIOS_SERIAL, _S.OS_MACHINE_ID),
        ),
        PlatformSpec(
            "linux",
            frozenset(
                {
                    _S.BOOT_DISK_SERIAL,
                    _S.PERMANENT_MAC,
                    _S.SMBIOS_SYSTEM_UUID,
                    _S.SMBIOS_SERIAL,
                    _S.OS_MACHINE_ID,
                }
            ),
            (_S.BOOT_DISK_SERIAL, _S.PERMANENT_MAC, _S.OS_MACHINE_ID),
        ),
        PlatformSpec("ios", frozenset({_S.OS_MACHINE_ID}), (_S.OS_MACHINE_ID,)),
        PlatformSpec("android", frozenset({_S.OS_MACHINE_ID}), (_S.OS_MACHINE_ID,)),
        PlatformSpec("other", frozenset(), ()),
    )
}


def platform_spec(name: str) -> PlatformSpec:
    """The description of a platform by name (``windows``, ``macos``, ``linux``, ...)."""
    return _PLATFORMS[name]


def _current_platform() -> str:
    if sys.platform == "win32":
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    if sys.platform.startswith("linux"):
        return "linux"
    return "other"


def _real_reader(name: str) -> Reader:
    if name == "windows":
        return readers.windows_reader()
    if name == "macos":
        return readers.macos_reader()
    if name == "linux":
        return readers.linux_reader()
    return readers.unsupported_reader()


def _parse_pin(sources: Sequence[Source | str] | None, allow_os_install_ids: bool) -> list[Source]:
    """Validate a pin before any read; ``None`` means the default order."""
    if sources is None:
        return []
    if isinstance(sources, str | bytes):
        raise InvalidOptionsError("sources must be a list of source labels, not a single string")
    try:
        items = list(sources)
    except TypeError as exc:
        raise InvalidOptionsError("sources must be a list of source labels") from exc
    if not items:
        raise InvalidOptionsError("sources must not be empty")
    parsed: list[Source] = []
    for index, item in enumerate(items):
        try:
            parsed.append(item if isinstance(item, Source) else Source(item))
        except ValueError as exc:
            raise InvalidOptionsError(
                f"sources[{index}] is not one of the six source labels"
            ) from exc
    if len(set(parsed)) != len(parsed):
        raise InvalidOptionsError("sources must not repeat a label")
    if Source.OS_MACHINE_ID in parsed and not allow_os_install_ids:
        raise InvalidOptionsError(
            "sources lists os-machine-id, which needs allow_os_install_ids=True: "
            "OS-install ids are copied with a disk image"
        )
    return parsed


def _read_source(spec: PlatformSpec, read: Reader, source: Source) -> str:
    if source not in spec.implemented:
        raise ReadFailure(SourceFailure.NOT_ON_THIS_PLATFORM)
    if spec.name == "windows" and source is Source.SMBIOS_SERIAL:
        first: ReadFailure | None = None
        for key in _WINDOWS_SERIAL_CHAIN:
            try:
                return read(key)
            except ReadFailure as failure:
                first = first or failure
        raise first if first is not None else ReadFailure(SourceFailure.MISSING)
    return read(source.value)


def run_detection(
    spec: PlatformSpec,
    read: Reader,
    account_id: str | UUID,
    *,
    sources: Sequence[Source | str] | None = None,
    allow_os_install_ids: bool = False,
) -> HardwareFingerprint:
    """Detect over a platform description and reader.

    Raises:
        InvalidNamespaceError: ``account_id`` is not a lowercase hyphenated UUID.
        InvalidOptionsError: the pin is empty, repeats or misspells a label, or
            lists ``os-machine-id`` without the opt-in.
        NoUsableSourceError: no source in the order produced a usable value.
    """
    namespace = validate_namespace(account_id)
    pin = _parse_pin(sources, allow_os_install_ids)
    if sources is not None:
        order = pin
    else:
        order = [
            source
            for source in spec.default_order
            if allow_os_install_ids or source is not Source.OS_MACHINE_ID
        ]

    attempts: list[SourceAttempt] = []
    for source in order:
        try:
            value = _read_source(spec, read, source)
        except ReadFailure as failure:
            attempts.append(SourceAttempt(source, failure.reason, failure.os_error))
            continue
        return HardwareFingerprint(
            value=hash_value(namespace, source, value), source=source, strength=source.strength
        )
    raise NoUsableSourceError(tuple(attempts))


@dataclass(frozen=True)
class Detector:
    """Detects this machine's hardware fingerprint.

    Attributes:
        account_id: The Tamga account UUID (lowercase, hyphenated) that namespaces the result.
        sources: Pin the sources tried, in order, replacing the default order.
        allow_os_install_ids: Opt in to ``os-machine-id`` (copied with disk images).
    """

    account_id: str | UUID
    sources: Sequence[Source | str] | None = None
    allow_os_install_ids: bool = False

    def detect(self) -> HardwareFingerprint:
        """Blocking read of a few milliseconds; see :func:`run_detection` for the errors."""
        name = _current_platform()
        return run_detection(
            platform_spec(name),
            _real_reader(name),
            self.account_id,
            sources=self.sources,
            allow_os_install_ids=self.allow_os_install_ids,
        )


def detect(
    account_id: str | UUID,
    *,
    sources: Sequence[Source | str] | None = None,
    allow_os_install_ids: bool = False,
) -> HardwareFingerprint:
    """Detect this machine's hardware fingerprint.

    The call is synchronous and takes a few milliseconds; run it with
    ``asyncio.to_thread`` inside async code. Nothing is cached or written to disk.
    """
    return Detector(account_id, sources=sources, allow_os_install_ids=allow_os_install_ids).detect()
