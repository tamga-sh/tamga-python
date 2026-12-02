"""Structure of the Linux reader, against small fake trees built under ``tmp_path``.

These trees are this repo's own and only prove the walk. What the contract
requires of the walk on real layouts is pinned by the shared ``linux-tree``
vectors (see ``test_hardware_vectors_*``).
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from tamga.fingerprint.hardware import linux
from tamga.fingerprint.hardware.linux import LinuxRoots
from tamga.fingerprint.hardware.model import ReadFailure, SourceFailure

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="symlinks in the fake tree")


def _write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _block_device(root: Path, name: str, maj_min: str, *, parent: str | None = None) -> None:
    """A disk (``parent is None``) or partition under ``sys/devices/pci0/block``."""
    rel = f"sys/devices/pci0/block/{parent}/{name}" if parent else f"sys/devices/pci0/block/{name}"
    _write(root, f"{rel}/dev", maj_min + "\n")
    if parent:
        _write(root, f"{rel}/partition", "1\n")
    link = root / "sys" / "dev" / "block" / maj_min
    link.parent.mkdir(parents=True, exist_ok=True)
    link.symlink_to(os.path.relpath(root / rel, link.parent))


def _dm_device(root: Path, name: str, maj_min: str, slaves: dict[str, Path]) -> None:
    rel = f"sys/devices/virtual/block/{name}"
    _write(root, f"{rel}/dev", maj_min + "\n")
    for slave_name, target in slaves.items():
        link = root / rel / "slaves" / slave_name
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to(os.path.relpath(target, link.parent))
    dev_link = root / "sys" / "dev" / "block" / maj_min
    dev_link.parent.mkdir(parents=True, exist_ok=True)
    dev_link.symlink_to(os.path.relpath(root / rel, dev_link.parent))


def _mountinfo(root: Path, maj_min: str) -> None:
    _write(
        root,
        "proc/self/mountinfo",
        f"22 1 {maj_min} / / rw,relatime shared:1 - ext4 /dev/x rw\n"
        "23 22 0:21 / /proc rw - proc proc rw\n",
    )


def _udev(root: Path, maj_min: str, body: str) -> None:
    _write(root, f"run/udev/data/b{maj_min}", body)


def test_partition_resolves_to_its_parent_disk_udev_record(tmp_path: Path) -> None:
    _block_device(tmp_path, "sda", "8:0")
    _block_device(tmp_path, "sda1", "8:1", parent="sda")
    _mountinfo(tmp_path, "8:1")
    _udev(tmp_path, "8:0", "E:ID_SERIAL_SHORT=DISKSERIAL1\n")
    _udev(tmp_path, "8:1", "E:ID_SERIAL_SHORT=PARTITIONSERIAL\n")

    identity = linux.read_boot_disk_identity(LinuxRoots.under(tmp_path))

    assert identity.udev_text == "E:ID_SERIAL_SHORT=DISKSERIAL1\n"
    assert identity.nvme_serial is None


def test_lvm_over_a_partition_follows_slaves_down_to_the_disk(tmp_path: Path) -> None:
    _block_device(tmp_path, "sda", "8:0")
    sda2 = tmp_path / "sys/devices/pci0/block/sda/sda2"
    _block_device(tmp_path, "sda2", "8:2", parent="sda")
    _dm_device(tmp_path, "dm-0", "253:0", {"sda2": sda2})
    _mountinfo(tmp_path, "253:0")
    _udev(tmp_path, "8:0", "E:ID_SERIAL_SHORT=BOTTOM\n")

    identity = linux.read_boot_disk_identity(LinuxRoots.under(tmp_path))

    assert identity.udev_text == "E:ID_SERIAL_SHORT=BOTTOM\n"


def test_raid_with_two_slaves_uses_the_bytewise_first_slave(tmp_path: Path) -> None:
    _block_device(tmp_path, "sda", "8:0")
    _block_device(tmp_path, "sdb", "8:16")
    _dm_device(
        tmp_path,
        "md0",
        "9:0",
        {
            "sdb": tmp_path / "sys/devices/pci0/block/sdb",
            "sda": tmp_path / "sys/devices/pci0/block/sda",
        },
    )
    _mountinfo(tmp_path, "9:0")
    _udev(tmp_path, "8:0", "E:ID_SERIAL_SHORT=FIRST\n")
    _udev(tmp_path, "8:16", "E:ID_SERIAL_SHORT=SECOND\n")

    assert linux.read_boot_disk_identity(LinuxRoots.under(tmp_path)).udev_text == (
        "E:ID_SERIAL_SHORT=FIRST\n"
    )


def test_nvme_without_udev_reads_the_controller_serial(tmp_path: Path) -> None:
    _block_device(tmp_path, "nvme0n1", "259:0")
    _write(tmp_path, "sys/class/nvme/nvme0/serial", "NVME-SERIAL \n")
    _mountinfo(tmp_path, "259:0")

    identity = linux.read_boot_disk_identity(LinuxRoots.under(tmp_path))

    assert identity.udev_text is None
    assert identity.nvme_serial == "NVME-SERIAL \n"


def test_missing_root_mount_is_missing(tmp_path: Path) -> None:
    _write(tmp_path, "proc/self/mountinfo", "23 22 0:21 / /proc rw - proc proc rw\n")

    with pytest.raises(ReadFailure) as excinfo:
        linux.read_boot_disk_identity(LinuxRoots.under(tmp_path))
    assert excinfo.value.reason is SourceFailure.MISSING


def test_anonymous_root_device_is_missing(tmp_path: Path) -> None:
    _mountinfo(tmp_path, "0:45")

    with pytest.raises(ReadFailure) as excinfo:
        linux.read_boot_disk_identity(LinuxRoots.under(tmp_path))
    assert excinfo.value.reason is SourceFailure.MISSING


def _nic(
    root: Path, name: str, address: str, *, assign: str = "0", device: str | None = "pci"
) -> None:
    _write(root, f"sys/class/net/{name}/address", address + "\n")
    _write(root, f"sys/class/net/{name}/addr_assign_type", assign + "\n")
    if device is not None:
        target = root / "sys" / "bus" / device
        target.mkdir(parents=True, exist_ok=True)
        dev_dir = root / "sys" / "class" / "net" / name / "device"
        dev_dir.mkdir(parents=True, exist_ok=True)
        (dev_dir / "subsystem").symlink_to(os.path.relpath(target, dev_dir))


def test_mac_picks_the_bytewise_first_eligible_interface(tmp_path: Path) -> None:
    _nic(tmp_path, "lo", "00:00:00:00:00:00", device=None)
    _nic(tmp_path, "eth1", "02:00:00:00:00:02")
    _nic(tmp_path, "eth0", "02:00:00:00:00:01")
    _nic(tmp_path, "enp0", "02:00:00:00:00:03", assign="3")  # random address
    _nic(tmp_path, "usb0", "02:00:00:00:00:04", device="usb")
    _nic(tmp_path, "br0", "02:00:00:00:00:05", device=None)  # no device link
    _nic(tmp_path, "aaa0", "00:00:00:00:00:00")  # all zero
    _nic(tmp_path, "aab0", "ff:ff:ff:ff:ff:ff")  # broadcast

    assert linux.read_permanent_mac(LinuxRoots.under(tmp_path)).strip() == "02:00:00:00:00:01"


def test_mac_without_an_eligible_interface_is_missing(tmp_path: Path) -> None:
    _nic(tmp_path, "veth0", "02:00:00:00:00:09", assign="3", device=None)

    with pytest.raises(ReadFailure) as excinfo:
        linux.read_permanent_mac(LinuxRoots.under(tmp_path))
    assert excinfo.value.reason is SourceFailure.MISSING


def test_machine_id_falls_back_to_the_dbus_copy(tmp_path: Path) -> None:
    _write(tmp_path, "var/lib/dbus/machine-id", "abc\n")

    assert linux.read_os_machine_id(LinuxRoots.under(tmp_path)) == "abc\n"


def test_machine_id_missing_everywhere_is_missing(tmp_path: Path) -> None:
    with pytest.raises(ReadFailure) as excinfo:
        linux.read_os_machine_id(LinuxRoots.under(tmp_path))
    assert excinfo.value.reason is SourceFailure.MISSING


@pytest.mark.skipif(getattr(os, "geteuid", lambda: 1)() == 0, reason="root reads mode-0 files")
def test_smbios_uuid_permission_denied_maps_to_its_own_reason(tmp_path: Path) -> None:
    _write(tmp_path, "sys/class/dmi/id/product_uuid", "x\n")
    (tmp_path / "sys/class/dmi/id/product_uuid").chmod(0)

    with pytest.raises(ReadFailure) as excinfo:
        linux.read_smbios_system_uuid(LinuxRoots.under(tmp_path))
    assert excinfo.value.reason is SourceFailure.PERMISSION_DENIED


def test_smbios_serial_candidates_keep_each_failure(tmp_path: Path) -> None:
    _write(tmp_path, "sys/class/dmi/id/board_serial", "BOARD\n")

    candidates = linux.read_smbios_serial_candidates(LinuxRoots.under(tmp_path))

    assert isinstance(candidates[0], ReadFailure)
    assert candidates[1] == "BOARD\n"


def test_oversized_file_is_an_io_error_not_a_huge_read(tmp_path: Path) -> None:
    _write(tmp_path, "etc/machine-id", "a" * (70 * 1024))

    with pytest.raises(ReadFailure) as excinfo:
        linux.read_os_machine_id(LinuxRoots.under(tmp_path))
    assert excinfo.value.reason is SourceFailure.IO_ERROR


def test_hostile_mountinfo_device_number_is_ignored(tmp_path: Path) -> None:
    _write(tmp_path, "proc/self/mountinfo", "22 1 ../../etc / / rw - ext4 /dev/x rw\n")

    with pytest.raises(ReadFailure):
        linux.read_boot_disk_identity(LinuxRoots.under(tmp_path))
