"""Platform readers keyed by reader key: raw reads, then normalise, then the placeholder gate.

A reader is a callable ``read(key) -> value`` that returns the finished (normalised
and placeholder-gated) value for one source, or raises
:class:`~tamga.fingerprint.hardware.model.ReadFailure` with the single reason. The
keys are the source labels, except on Windows where ``smbios-serial`` is the ordered
fallback of the two keys ``smbios-system-serial`` then ``smbios-board-serial``.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable

from tamga.fingerprint.hardware import linux, macos, normalise, smbios, udev, windows
from tamga.fingerprint.hardware import placeholder as placeholder_gate
from tamga.fingerprint.hardware.linux import LinuxRoot
from tamga.fingerprint.hardware.model import ReadFailure, SourceFailure

Reader = Callable[[str], str]
Normaliser = Callable[[bytes], str | None]


def require(reading: str | SourceFailure) -> str:
    """Return a usable value, or raise its reason."""
    if isinstance(reading, SourceFailure):
        raise ReadFailure(reading)
    return reading


def _judge(raw: bytes | ReadFailure, normaliser: Normaliser) -> str | ReadFailure:
    if isinstance(raw, ReadFailure):
        return raw
    reading = placeholder_gate.gate(normaliser(raw))
    return ReadFailure(reading) if isinstance(reading, SourceFailure) else reading


def resolve(candidates: Iterable[str | ReadFailure]) -> str:
    """The ordered fallback over the candidates that exist, each already judged.

    The first usable value wins; if none is usable the failure of the first
    existing candidate is raised (``missing`` if there is none).
    """
    first: ReadFailure | None = None
    for candidate in candidates:
        if isinstance(candidate, str):
            return candidate
        if first is None:
            first = candidate
    raise first if first is not None else ReadFailure(SourceFailure.MISSING)


def _boot_disk(root: LinuxRoot) -> str:
    identity = linux.read_boot_disk_identity(root)
    judged: list[str | ReadFailure] = []
    if isinstance(identity.udev_data, ReadFailure):
        judged.append(identity.udev_data)
    elif identity.udev_data is not None:
        judged.extend(
            ReadFailure(item) if isinstance(item, SourceFailure) else item
            for item in udev.candidates(identity.udev_data)
        )
    if identity.nvme_serial is not None:
        judged.append(_judge(identity.nvme_serial, normalise.serial))
    return resolve(judged)


def _permanent_mac(root: LinuxRoot) -> str:
    for raw in linux.iter_nic_addresses(root):
        mac = normalise.mac_from_text(raw)
        if mac is not None and not normalise.is_unusable_mac(mac):
            return mac
    raise ReadFailure(SourceFailure.MISSING)


def linux_reader(root: LinuxRoot | None = None) -> Reader:
    """Readers for Linux over ``root`` (``/`` by default)."""
    base = root if root is not None else LinuxRoot()

    def read(key: str) -> str:
        if key == "boot-disk-serial":
            return _boot_disk(base)
        if key == "permanent-mac":
            return _permanent_mac(base)
        if key == "smbios-system-uuid":
            raw = linux.read_smbios_system_uuid(base)
            return resolve([_judge(raw, normalise.uuid_from_text)])
        if key == "smbios-serial":
            return resolve(
                _judge(item, normalise.serial) for item in linux.read_smbios_serial_candidates(base)
            )
        if key == "os-machine-id":
            return resolve(
                _judge(item, normalise.machine_id)
                for item in linux.read_os_machine_id_candidates(base)
            )
        raise ReadFailure(SourceFailure.NOT_ON_THIS_PLATFORM)

    return read


def windows_reader() -> Reader:
    """Readers for Windows. The SMBIOS table is read once per reader, then reused."""
    cached: list[smbios.SmbiosFields | ReadFailure] = []

    def fields() -> smbios.SmbiosFields:
        if not cached:
            try:
                cached.append(smbios.parse_raw(windows.read_smbios_raw()))
            except ReadFailure as failure:
                cached.append(failure)
        outcome = cached[0]
        if isinstance(outcome, ReadFailure):
            raise outcome
        return outcome

    def read(key: str) -> str:
        if key == "smbios-system-uuid":
            return require(fields().system_uuid)
        if key == "smbios-system-serial":
            return require(fields().system_serial)
        if key == "smbios-board-serial":
            return require(fields().board_serial)
        if key == "boot-disk-serial":
            return require(placeholder_gate.gate(normalise.serial(windows.read_boot_disk_serial())))
        if key == "permanent-mac":
            mac = normalise.mac_from_bytes(windows.read_permanent_mac())
            return require(placeholder_gate.gate(mac))
        if key == "os-machine-id":
            guid = windows.read_machine_guid().encode("utf-8")
            return require(placeholder_gate.gate(normalise.machine_id(guid)))
        raise ReadFailure(SourceFailure.NOT_ON_THIS_PLATFORM)

    return read


def macos_reader() -> Reader:
    """Readers for macOS (IOKit)."""

    def read(key: str) -> str:
        if key == "platform-uuid":
            uuid = macos.read_platform_uuid().encode("utf-8")
            return require(placeholder_gate.gate(normalise.uuid_from_text(uuid)))
        if key == "smbios-serial":
            serial = macos.read_platform_serial().encode("utf-8")
            return require(placeholder_gate.gate(normalise.serial(serial)))
        raise ReadFailure(SourceFailure.NOT_ON_THIS_PLATFORM)

    return read


def unsupported_reader() -> Reader:
    """A platform with no reader: every source is ``not-on-this-platform``."""

    def read(key: str) -> str:
        raise ReadFailure(SourceFailure.NOT_ON_THIS_PLATFORM)

    return read
