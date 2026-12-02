"""Linux readers: plain file reads under injectable roots. No process, no native code.

Every function returns raw text or raises
:class:`~tamga.fingerprint.hardware.model.ReadFailure`; normalisation,
placeholder rejection and udev text parsing happen in the callers. The four
filesystem roots are injectable so tests can point them at a materialised fake
tree; production uses the real ones.

Every read is size-capped, and every value used to build a path (a ``maj:min``
pair, a device name from a directory listing) is checked against a strict
pattern first, so a hostile sysfs or mountinfo cannot walk out of the tree.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

from tamga.fingerprint.hardware.model import (
    ReadFailure,
    SourceFailure,
    failure_from_oserror,
)

_MAX_FILE_BYTES = 64 * 1024
_MAX_DEVICE_DEPTH = 16
_MAJ_MIN = re.compile(r"^[0-9]{1,10}:[0-9]{1,10}$")
_SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:+@-]{0,255}$")
_NVME_NAMESPACE = re.compile(r"^(nvme[0-9]+)n[0-9]+$")
_ZERO_MAC = "00:00:00:00:00:00"
_BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"


@dataclass(frozen=True)
class LinuxRoots:
    """Where the kernel and system files live. Tests substitute a fake tree."""

    sys: str = "/sys"
    run: str = "/run"
    proc: str = "/proc"
    etc: str = "/etc"
    var: str = "/var"

    @classmethod
    def under(cls, root: str | os.PathLike[str]) -> LinuxRoots:
        """Roots for a tree laid out like ``/`` beneath ``root``."""
        base = Path(root)
        return cls(
            sys=str(base / "sys"),
            run=str(base / "run"),
            proc=str(base / "proc"),
            etc=str(base / "etc"),
            var=str(base / "var"),
        )


@dataclass(frozen=True)
class DiskIdentity:
    """Raw serial material for the disk holding ``/``; parsed by the caller.

    Attributes:
        udev_text: The udev database record of the physical disk, if present.
        nvme_serial: The controller's ``serial`` file, if the disk is NVMe and
            the file is readable.
    """

    udev_text: str | None
    nvme_serial: str | None


def _read_text(path: str) -> str:
    try:
        with open(path, "rb") as handle:
            data = handle.read(_MAX_FILE_BYTES + 1)
    except OSError as exc:
        raise failure_from_oserror(exc) from exc
    if len(data) > _MAX_FILE_BYTES:
        raise ReadFailure(SourceFailure.IO_ERROR)
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ReadFailure(SourceFailure.MISSING) from exc


def _bytewise(names: list[str]) -> list[str]:
    return sorted(names, key=lambda name: name.encode("utf-8"))


def _unescape_mountinfo(field: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), field)


def root_device_number(roots: LinuxRoots) -> str:
    """Return the ``maj:min`` of the mount whose mount point is ``/``.

    When several entries mount ``/`` the last one (the topmost) is used.
    """
    text = _read_text(os.path.join(roots.proc, "self", "mountinfo"))
    found: str | None = None
    for line in text.splitlines():
        fields = line.split(" ")
        if len(fields) < 5:
            continue
        if _unescape_mountinfo(fields[4]) == "/" and _MAJ_MIN.match(fields[2]):
            found = fields[2]
    if found is None:
        raise ReadFailure(SourceFailure.MISSING)
    return found


def _device_path(roots: LinuxRoots, maj_min: str) -> str:
    return os.path.realpath(os.path.join(roots.sys, "dev", "block", maj_min))


def _resolve_physical_disk(roots: LinuxRoots, maj_min: str) -> tuple[str, str]:
    """Follow a block device down to its physical disk; return ``(maj:min, sysfs path)``.

    A partition resolves to its parent disk. A dm or md device follows its
    ``slaves/``; with more than one slave the one whose name sorts first
    bytewise is used.
    """
    if not _MAJ_MIN.match(maj_min):
        raise ReadFailure(SourceFailure.MISSING)
    path = _device_path(roots, maj_min)
    if not os.path.isdir(path):
        raise ReadFailure(SourceFailure.MISSING)
    for _ in range(_MAX_DEVICE_DEPTH):
        if os.path.exists(os.path.join(path, "partition")):
            path = os.path.dirname(path)
            continue
        slaves_dir = os.path.join(path, "slaves")
        try:
            slaves = [name for name in os.listdir(slaves_dir) if _SAFE_NAME.match(name)]
        except OSError:
            slaves = []
        if slaves:
            path = os.path.realpath(os.path.join(slaves_dir, _bytewise(slaves)[0]))
            continue
        number = _read_text(os.path.join(path, "dev")).strip()
        if not _MAJ_MIN.match(number):
            raise ReadFailure(SourceFailure.MISSING)
        return number, path
    raise ReadFailure(SourceFailure.MISSING)


def read_boot_disk_identity(roots: LinuxRoots) -> DiskIdentity:
    """Locate the physical disk behind ``/`` and return its raw serial material."""
    disk_number, disk_path = _resolve_physical_disk(roots, root_device_number(roots))

    udev_text: str | None
    try:
        udev_text = _read_text(os.path.join(roots.run, "udev", "data", f"b{disk_number}"))
    except ReadFailure as failure:
        if failure.reason is not SourceFailure.MISSING:
            raise
        udev_text = None

    nvme_serial: str | None = None
    match = _NVME_NAMESPACE.match(os.path.basename(disk_path))
    if match is not None:
        try:
            nvme_serial = _read_text(
                os.path.join(roots.sys, "class", "nvme", match.group(1), "serial")
            )
        except ReadFailure as failure:
            if failure.reason is not SourceFailure.MISSING:
                raise
    return DiskIdentity(udev_text=udev_text, nvme_serial=nvme_serial)


def read_permanent_mac(roots: LinuxRoots) -> str:
    """Return the raw ``address`` of the first eligible physical NIC (by bytewise name).

    Eligible: ``addr_assign_type == 0``, a ``device`` link whose subsystem is
    not ``usb``, not ``lo``, and not an all-zero or broadcast address.
    """
    net = os.path.join(roots.sys, "class", "net")
    try:
        names = [name for name in os.listdir(net) if _SAFE_NAME.match(name) and name != "lo"]
    except OSError as exc:
        raise failure_from_oserror(exc) from exc
    for name in _bytewise(names):
        base = os.path.join(net, name)
        try:
            if _read_text(os.path.join(base, "addr_assign_type")).strip() != "0":
                continue
            if not os.path.lexists(os.path.join(base, "device")):
                continue
            subsystem = os.path.basename(
                os.path.realpath(os.path.join(base, "device", "subsystem"))
            )
            if subsystem == "usb":
                continue
            address = _read_text(os.path.join(base, "address"))
        except ReadFailure as failure:
            if failure.reason in (SourceFailure.MISSING, SourceFailure.PERMISSION_DENIED):
                continue
            raise
        if address.strip().lower() in (_ZERO_MAC, _BROADCAST_MAC):
            continue
        return address
    raise ReadFailure(SourceFailure.MISSING)


def read_smbios_system_uuid(roots: LinuxRoots) -> str:
    """Return the raw ``product_uuid`` (root-only on most systems: ``permission-denied``)."""
    return _read_text(os.path.join(roots.sys, "class", "dmi", "id", "product_uuid"))


def read_smbios_serial_candidates(roots: LinuxRoots) -> list[str | ReadFailure]:
    """Return ``product_serial`` then ``board_serial``, each a raw value or its failure."""
    candidates: list[str | ReadFailure] = []
    for name in ("product_serial", "board_serial"):
        try:
            candidates.append(_read_text(os.path.join(roots.sys, "class", "dmi", "id", name)))
        except ReadFailure as failure:
            candidates.append(failure)
    return candidates


def read_os_machine_id(roots: LinuxRoots) -> str:
    """Return ``/etc/machine-id``, else ``/var/lib/dbus/machine-id`` (raw)."""
    # A real error (permission, I/O) outranks "missing" when both files fail.
    worst = ReadFailure(SourceFailure.MISSING)
    for path in (
        os.path.join(roots.etc, "machine-id"),
        os.path.join(roots.var, "lib", "dbus", "machine-id"),
    ):
        try:
            return _read_text(path)
        except ReadFailure as failure:
            if worst.reason is SourceFailure.MISSING:
                worst = failure
    raise worst
