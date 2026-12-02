"""Linux readers: plain file reads under one injectable root. No process, no native code.

Every function returns raw **bytes** (a value is judged byte by byte by the
caller, never decoded here) or raises
:class:`~tamga.fingerprint.hardware.model.ReadFailure`. Normalisation,
placeholder rejection, udev text parsing and the within-source ordered
fallback happen in the callers.

One root prefix ``R`` (default ``/``) covers every path: ``/sys``, ``/run``,
``/proc``, ``/etc`` and ``/var`` are read as ``R/sys`` and so on, so a test can
point it at a materialised fake tree. Every read is size-capped, and names that
come from a directory listing are only ever joined as a single path component.
"""

from __future__ import annotations

import os
import re
import stat
from collections.abc import Iterator
from dataclasses import dataclass

from tamga.fingerprint.hardware.model import (
    ReadFailure,
    SourceFailure,
    failure_from_oserror,
)

_MAX_FILE_BYTES = 64 * 1024
#: A host with many mounts (a Kubernetes node) has a mountinfo far past the cap that suits
#: sysfs and udev files, so it gets its own, matching tamga-rust's 8 MiB.
MAX_MOUNTINFO_BYTES = 8 * 1024 * 1024
_READ_CHUNK = 64 * 1024
#: More device-chain steps than this is a loop or an absurd stack: ``io-error``.
MAX_DEVICE_STEPS = 32
_MAJ_MIN = re.compile(rb"^[0-9]+:[0-9]+$")
_NVME_NAMESPACE = re.compile(r"(nvme[0-9]+)n[0-9]+")


@dataclass(frozen=True)
class LinuxRoot:
    """The prefix under which ``/sys``, ``/run``, ``/proc``, ``/etc`` and ``/var`` live."""

    prefix: str = "/"

    def path(self, *parts: str) -> str:
        """Join ``parts`` (absolute-style, relative to ``/``) under the prefix."""
        return os.path.join(self.prefix, *[part.lstrip("/") for part in parts])


@dataclass(frozen=True)
class DiskIdentity:
    """Raw serial material for the physical disk behind ``/``; parsed by the caller.

    Attributes:
        udev_data: The disk's udev database record, ``None`` if there is none,
            or the failure that stopped it being read.
        nvme_serial: The controller ``serial`` file when the disk is named
            ``nvme<N>n<M>``; ``None`` for other names or an absent file, or the
            failure that stopped it being read.
    """

    udev_data: bytes | ReadFailure | None
    nvme_serial: bytes | ReadFailure | None


def _read_bytes(path: str, limit: int = _MAX_FILE_BYTES) -> bytes:
    """Read a regular file of at most ``limit`` bytes; anything else is an ``io-error``.

    The file is opened non-blocking and checked with ``fstat`` before any read, so a FIFO or
    a device node planted at one of these paths cannot make the detector hang.
    """
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    except OSError as exc:
        raise failure_from_oserror(exc) from exc
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ReadFailure(SourceFailure.IO_ERROR)
        chunks: list[bytes] = []
        total = 0
        while total <= limit:
            chunk = os.read(fd, min(_READ_CHUNK, limit + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    except OSError as exc:
        raise failure_from_oserror(exc) from exc
    finally:
        os.close(fd)
    if total > limit:
        raise ReadFailure(SourceFailure.IO_ERROR)
    return b"".join(chunks)


def read_optional(path: str) -> bytes | ReadFailure | None:
    """Read a candidate: ``None`` if it does not exist, else its bytes or its failure."""
    try:
        return _read_bytes(path)
    except ReadFailure as failure:
        return None if failure.reason is SourceFailure.MISSING else failure


def _bytewise(names: list[str]) -> list[str]:
    return sorted(names, key=os.fsencode)


def _unescape_mountinfo(field: bytes) -> bytes:
    return re.sub(rb"\\([0-7]{3})", lambda m: bytes([int(m.group(1), 8) & 0xFF]), field)


def root_device_number(root: LinuxRoot) -> str:
    """Return the ``maj:min`` of the mount whose mount point is exactly ``/``.

    When several lines match, the last one wins (the topmost mount, so an
    initramfs ``rootfs`` line does not win over the real root).
    """
    data = _read_bytes(root.path("proc", "self", "mountinfo"), MAX_MOUNTINFO_BYTES)
    found: bytes | None = None
    for line in data.split(b"\n"):
        fields = line.split(b" ")
        if len(fields) >= 5 and _unescape_mountinfo(fields[4]) == b"/":
            found = fields[2]
    if found is None or _MAJ_MIN.fullmatch(found) is None:
        raise ReadFailure(SourceFailure.MISSING)
    return found.decode("ascii")


def _resolve_physical_disk(root: LinuxRoot, maj_min: str) -> str:
    """Walk the device chain down to the physical disk and return its sysfs directory.

    Devices are recognised by markers, never by names: a ``partition`` file
    means a partition (continue with the parent directory), a ``dm`` or ``md``
    subdirectory means a stacked device (continue with the first ``slaves/``
    entry, bytewise), anything else is the physical disk.
    """
    path = os.path.realpath(root.path("sys", "dev", "block", maj_min))
    if not os.path.isdir(path):
        raise ReadFailure(SourceFailure.MISSING)
    # Each hop (partition to parent, stacked device to slave) is one step; the last pass
    # only recognises the physical disk and is not a step.
    for _ in range(MAX_DEVICE_STEPS + 1):
        if os.path.exists(os.path.join(path, "partition")):
            path = os.path.dirname(path)
            continue
        if os.path.isdir(os.path.join(path, "dm")) or os.path.isdir(os.path.join(path, "md")):
            slaves_dir = os.path.join(path, "slaves")
            try:
                slaves = os.listdir(slaves_dir)
            except OSError:
                slaves = []
            if not slaves:
                raise ReadFailure(SourceFailure.MISSING)
            path = os.path.realpath(os.path.join(slaves_dir, _bytewise(slaves)[0]))
            continue
        return path
    raise ReadFailure(SourceFailure.IO_ERROR)


def read_boot_disk_identity(root: LinuxRoot) -> DiskIdentity:
    """Locate the physical disk behind ``/`` and return its raw serial material.

    Raises:
        ReadFailure: ``missing`` for no mountinfo, no ``/`` line, an absent block
            node or an empty ``slaves/``; ``io-error`` for a chain over the
            step bound.
    """
    disk_dir = _resolve_physical_disk(root, root_device_number(root))
    number = _read_bytes(os.path.join(disk_dir, "dev")).strip(b" \t\r\n\x0b\x0c")
    if _MAJ_MIN.fullmatch(number) is None:
        raise ReadFailure(SourceFailure.MISSING)

    udev_data = read_optional(root.path("run", "udev", "data", f"b{number.decode('ascii')}"))
    nvme_serial: bytes | ReadFailure | None = None
    match = _NVME_NAMESPACE.fullmatch(os.path.basename(disk_dir))
    if match is not None:
        nvme_serial = read_optional(root.path("sys", "class", "nvme", match.group(1), "serial"))
    return DiskIdentity(udev_data=udev_data, nvme_serial=nvme_serial)


def iter_nic_addresses(root: LinuxRoot) -> Iterator[bytes]:
    """Yield the raw ``address`` of each structurally eligible interface, bytewise by name.

    An interface is structurally eligible when its name is not ``lo``, its
    ``addr_assign_type`` file exists and trims to ``0``, ``<if>/device`` is a
    symlink and ``<if>/device/subsystem`` is a symlink whose target's last path
    component is not ``usb``. One that fails a test is skipped, never an error.
    Whether the address is a usable MAC (valid, not all-zero, not broadcast) is
    the caller's check, so it can move on to the next interface.

    Raises:
        ReadFailure: ``missing`` when ``/sys/class/net`` does not exist.
    """
    net = root.path("sys", "class", "net")
    try:
        names = os.listdir(net)
    except OSError as exc:
        raise failure_from_oserror(exc) from exc
    for name in _bytewise(names):
        if name == "lo":
            continue
        base = os.path.join(net, name)
        device = os.path.join(base, "device")
        try:
            assign = _read_bytes(os.path.join(base, "addr_assign_type"))
            if assign.strip(b" \t\r\n\x0b\x0c") != b"0":
                continue
            if not os.path.islink(device):
                continue
            subsystem = os.path.join(device, "subsystem")
            if not os.path.islink(subsystem):
                continue
            if os.path.basename(os.readlink(subsystem).rstrip("/")) == "usb":
                continue
            address = _read_bytes(os.path.join(base, "address"))
        except (ReadFailure, OSError):
            continue
        yield address


def read_smbios_system_uuid(root: LinuxRoot) -> bytes:
    """Return the raw ``product_uuid`` (root-only on most systems: ``permission-denied``)."""
    return _read_bytes(root.path("sys", "class", "dmi", "id", "product_uuid"))


def read_smbios_serial_candidates(root: LinuxRoot) -> list[bytes | ReadFailure]:
    """Return the existing ones of ``product_serial`` then ``board_serial``, in that order."""
    candidates: list[bytes | ReadFailure] = []
    for name in ("product_serial", "board_serial"):
        found = read_optional(root.path("sys", "class", "dmi", "id", name))
        if found is not None:
            candidates.append(found)
    return candidates


def read_os_machine_id_candidates(root: LinuxRoot) -> list[bytes | ReadFailure]:
    """Return the existing ones of ``/etc/machine-id`` then ``/var/lib/dbus/machine-id``."""
    candidates: list[bytes | ReadFailure] = []
    for path in (root.path("etc", "machine-id"), root.path("var", "lib", "dbus", "machine-id")):
        found = read_optional(path)
        if found is not None:
            candidates.append(found)
    return candidates
