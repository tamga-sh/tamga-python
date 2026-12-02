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
from tamga.fingerprint.hardware.linux import LinuxRoot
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
    (root / rel / "dm").mkdir(exist_ok=True)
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

    identity = linux.read_boot_disk_identity(LinuxRoot(str(tmp_path)))

    assert identity.udev_data == b"E:ID_SERIAL_SHORT=DISKSERIAL1\n"
    assert identity.nvme_serial is None


def test_lvm_over_a_partition_follows_slaves_down_to_the_disk(tmp_path: Path) -> None:
    _block_device(tmp_path, "sda", "8:0")
    sda2 = tmp_path / "sys/devices/pci0/block/sda/sda2"
    _block_device(tmp_path, "sda2", "8:2", parent="sda")
    _dm_device(tmp_path, "dm-0", "253:0", {"sda2": sda2})
    _mountinfo(tmp_path, "253:0")
    _udev(tmp_path, "8:0", "E:ID_SERIAL_SHORT=BOTTOM\n")

    identity = linux.read_boot_disk_identity(LinuxRoot(str(tmp_path)))

    assert identity.udev_data == b"E:ID_SERIAL_SHORT=BOTTOM\n"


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

    assert linux.read_boot_disk_identity(LinuxRoot(str(tmp_path))).udev_data == (
        b"E:ID_SERIAL_SHORT=FIRST\n"
    )


def test_nvme_without_udev_reads_the_controller_serial(tmp_path: Path) -> None:
    _block_device(tmp_path, "nvme0n1", "259:0")
    _write(tmp_path, "sys/class/nvme/nvme0/serial", "NVME-SERIAL \n")
    _mountinfo(tmp_path, "259:0")

    identity = linux.read_boot_disk_identity(LinuxRoot(str(tmp_path)))

    assert identity.udev_data is None
    assert identity.nvme_serial == b"NVME-SERIAL \n"


def test_missing_root_mount_is_missing(tmp_path: Path) -> None:
    _write(tmp_path, "proc/self/mountinfo", "23 22 0:21 / /proc rw - proc proc rw\n")

    with pytest.raises(ReadFailure) as excinfo:
        linux.read_boot_disk_identity(LinuxRoot(str(tmp_path)))
    assert excinfo.value.reason is SourceFailure.MISSING


def test_anonymous_root_device_is_missing(tmp_path: Path) -> None:
    _mountinfo(tmp_path, "0:45")

    with pytest.raises(ReadFailure) as excinfo:
        linux.read_boot_disk_identity(LinuxRoot(str(tmp_path)))
    assert excinfo.value.reason is SourceFailure.MISSING


def _nic(
    root: Path, name: str, address: str, *, assign: str = "0", device: str | None = "pci"
) -> None:
    _write(root, f"sys/class/net/{name}/address", address + "\n")
    _write(root, f"sys/class/net/{name}/addr_assign_type", assign + "\n")
    if device is not None:
        bus = root / "sys" / "bus" / device
        bus.mkdir(parents=True, exist_ok=True)
        dev_dir = root / "sys" / "devices" / "nics" / name
        dev_dir.mkdir(parents=True, exist_ok=True)
        (dev_dir / "subsystem").symlink_to(os.path.relpath(bus, dev_dir))
        link = root / "sys" / "class" / "net" / name / "device"
        link.symlink_to(os.path.relpath(dev_dir, link.parent))


def _addresses(root: Path) -> list[bytes]:
    return list(linux.iter_nic_addresses(LinuxRoot(str(root))))


def test_nic_walk_yields_structurally_eligible_interfaces_bytewise(tmp_path: Path) -> None:
    _nic(tmp_path, "lo", "00:00:00:00:00:00", device=None)
    _nic(tmp_path, "eth1", "02:00:00:00:00:02")
    _nic(tmp_path, "eth0", "02:00:00:00:00:01")
    _nic(tmp_path, "enp0", "02:00:00:00:00:03", assign="3")  # random address
    _nic(tmp_path, "usb0", "02:00:00:00:00:04", device="usb")
    _nic(tmp_path, "br0", "02:00:00:00:00:05", device=None)  # no device link
    # Address validity (zero, broadcast) is the caller's check, so these are yielded in order.
    _nic(tmp_path, "aaa0", "00:00:00:00:00:00")
    _nic(tmp_path, "eth2", "ff:ff:ff:ff:ff:ff")

    assert _addresses(tmp_path) == [
        b"00:00:00:00:00:00\n",
        b"02:00:00:00:00:01\n",
        b"02:00:00:00:00:02\n",
        b"ff:ff:ff:ff:ff:ff\n",
    ]


def test_nic_walk_without_an_eligible_interface_yields_nothing(tmp_path: Path) -> None:
    _nic(tmp_path, "veth0", "02:00:00:00:00:09", assign="3", device=None)

    assert _addresses(tmp_path) == []


def test_nic_walk_without_sysfs_net_is_missing(tmp_path: Path) -> None:
    with pytest.raises(ReadFailure) as excinfo:
        _addresses(tmp_path)
    assert excinfo.value.reason is SourceFailure.MISSING


def test_machine_id_candidates_skip_absent_files_and_keep_order(tmp_path: Path) -> None:
    _write(tmp_path, "var/lib/dbus/machine-id", "abc\n")
    assert linux.read_os_machine_id_candidates(LinuxRoot(str(tmp_path))) == [b"abc\n"]

    _write(tmp_path, "etc/machine-id", "first\n")
    assert linux.read_os_machine_id_candidates(LinuxRoot(str(tmp_path))) == [b"first\n", b"abc\n"]


def test_machine_id_with_no_candidate_is_an_empty_list(tmp_path: Path) -> None:
    assert linux.read_os_machine_id_candidates(LinuxRoot(str(tmp_path))) == []


@pytest.mark.skipif(getattr(os, "geteuid", lambda: 1)() == 0, reason="root reads mode-0 files")
def test_smbios_uuid_permission_denied_maps_to_its_own_reason(tmp_path: Path) -> None:
    _write(tmp_path, "sys/class/dmi/id/product_uuid", "x\n")
    (tmp_path / "sys/class/dmi/id/product_uuid").chmod(0)

    with pytest.raises(ReadFailure) as excinfo:
        linux.read_smbios_system_uuid(LinuxRoot(str(tmp_path)))
    assert excinfo.value.reason is SourceFailure.PERMISSION_DENIED


def test_smbios_serial_candidates_are_the_existing_ones_in_order(tmp_path: Path) -> None:
    _write(tmp_path, "sys/class/dmi/id/board_serial", "BOARD\n")
    assert linux.read_smbios_serial_candidates(LinuxRoot(str(tmp_path))) == [b"BOARD\n"]

    _write(tmp_path, "sys/class/dmi/id/product_serial", "SYSTEM\n")
    assert linux.read_smbios_serial_candidates(LinuxRoot(str(tmp_path))) == [
        b"SYSTEM\n",
        b"BOARD\n",
    ]


def test_oversized_file_is_an_io_error_not_a_huge_read(tmp_path: Path) -> None:
    _write(tmp_path, "etc/machine-id", "a" * (70 * 1024))

    (candidate,) = linux.read_os_machine_id_candidates(LinuxRoot(str(tmp_path)))
    assert isinstance(candidate, ReadFailure)
    assert candidate.reason is SourceFailure.IO_ERROR


def test_hostile_mountinfo_device_number_is_ignored(tmp_path: Path) -> None:
    _write(tmp_path, "proc/self/mountinfo", "22 1 ../../etc / / rw - ext4 /dev/x rw\n")

    with pytest.raises(ReadFailure) as excinfo:
        linux.read_boot_disk_identity(LinuxRoot(str(tmp_path)))
    assert excinfo.value.reason is SourceFailure.MISSING


def test_device_chain_over_32_steps_is_an_io_error(tmp_path: Path) -> None:
    # A dm device whose only slave is itself loops forever.
    _block_device(tmp_path, "sda", "8:0")
    loop = tmp_path / "sys/devices/virtual/block/dm-0"
    _write(tmp_path, "sys/devices/virtual/block/dm-0/dev", "253:0\n")
    (loop / "dm").mkdir()
    (loop / "slaves").mkdir()
    (loop / "slaves" / "dm-0").symlink_to(loop)
    link = tmp_path / "sys" / "dev" / "block" / "253:0"
    link.parent.mkdir(parents=True, exist_ok=True)
    link.symlink_to(os.path.relpath(loop, link.parent))
    _mountinfo(tmp_path, "253:0")

    with pytest.raises(ReadFailure) as excinfo:
        linux.read_boot_disk_identity(LinuxRoot(str(tmp_path)))
    assert excinfo.value.reason is SourceFailure.IO_ERROR


def test_stacked_device_without_slaves_is_missing(tmp_path: Path) -> None:
    dm = tmp_path / "sys/devices/virtual/block/dm-0"
    _write(tmp_path, "sys/devices/virtual/block/dm-0/dev", "253:0\n")
    (dm / "dm").mkdir()
    link = tmp_path / "sys" / "dev" / "block" / "253:0"
    link.parent.mkdir(parents=True, exist_ok=True)
    link.symlink_to(os.path.relpath(dm, link.parent))
    _mountinfo(tmp_path, "253:0")

    with pytest.raises(ReadFailure) as excinfo:
        linux.read_boot_disk_identity(LinuxRoot(str(tmp_path)))
    assert excinfo.value.reason is SourceFailure.MISSING


def test_last_root_mountinfo_line_wins(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "proc/self/mountinfo",
        "1 0 0:2 / / rw - rootfs rootfs rw\n22 1 8:1 / / rw - ext4 /dev/x rw\n",
    )

    assert linux.root_device_number(LinuxRoot(str(tmp_path))) == "8:1"


def test_disk_dev_file_that_is_not_a_device_number_is_missing(tmp_path: Path) -> None:
    _block_device(tmp_path, "sda", "8:0")
    _write(tmp_path, "sys/devices/pci0/block/sda/dev", "not-a-number\n")
    _mountinfo(tmp_path, "8:0")

    with pytest.raises(ReadFailure) as excinfo:
        linux.read_boot_disk_identity(LinuxRoot(str(tmp_path)))
    assert excinfo.value.reason is SourceFailure.MISSING


def _padded_mountinfo(root: Path, root_majmin: str, size: int) -> None:
    """A mountinfo of at least ``size`` bytes: many pod-style mounts, then the real root last."""
    filler = "".join(
        f"{100 + n} 22 0:{200 + n} / /var/lib/kubelet/pods/{n:040d}/volumes/x rw - tmpfs tmpfs rw\n"
        for n in range(size // 100 + 1)
    )
    _write(
        root,
        "proc/self/mountinfo",
        filler + f"22 1 {root_majmin} / / rw,relatime - ext4 /dev/x rw\n",
    )


@pytest.mark.parametrize("size", [70 * 1024, 300 * 1024, 4 * 1024 * 1024])
def test_a_large_mountinfo_still_resolves_the_boot_disk(tmp_path: Path, size: int) -> None:
    # Hosts with many mounts (Kubernetes nodes) have a mountinfo far past the 64 KiB cap that is
    # right for sysfs files: the cap must not turn into a different fingerprint source.
    _block_device(tmp_path, "sda", "8:0")
    _padded_mountinfo(tmp_path, "8:0", size)
    _udev(tmp_path, "8:0", "E:ID_SERIAL_SHORT=BIG-MOUNTINFO\n")
    assert (tmp_path / "proc/self/mountinfo").stat().st_size > size

    identity = linux.read_boot_disk_identity(LinuxRoot(str(tmp_path)))

    assert identity.udev_data == b"E:ID_SERIAL_SHORT=BIG-MOUNTINFO\n"


def test_a_mountinfo_over_the_cap_is_an_io_error(tmp_path: Path) -> None:
    _block_device(tmp_path, "sda", "8:0")
    _write(tmp_path, "proc/self/mountinfo", "x" * (linux.MAX_MOUNTINFO_BYTES + 1))

    with pytest.raises(ReadFailure) as excinfo:
        linux.read_boot_disk_identity(LinuxRoot(str(tmp_path)))
    assert excinfo.value.reason is SourceFailure.IO_ERROR


def test_only_regular_files_are_read(tmp_path: Path) -> None:
    # A FIFO must not block the detector: it is refused without being opened for a read.
    fifo = tmp_path / "etc" / "machine-id"
    fifo.parent.mkdir(parents=True)
    os.mkfifo(fifo)

    (candidate,) = linux.read_os_machine_id_candidates(LinuxRoot(str(tmp_path)))

    assert isinstance(candidate, ReadFailure)
    assert candidate.reason is SourceFailure.IO_ERROR


def test_a_read_error_after_open_is_an_io_error_and_the_descriptor_is_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(tmp_path, "etc/machine-id", "abc\n")
    closed: list[int] = []
    real_close = os.close

    def failing_read(fd: int, size: int) -> bytes:
        raise OSError(5, "Input/output error")

    monkeypatch.setattr(os, "read", failing_read)
    monkeypatch.setattr(os, "close", lambda fd: (closed.append(fd), real_close(fd))[1])

    (candidate,) = linux.read_os_machine_id_candidates(LinuxRoot(str(tmp_path)))

    assert isinstance(candidate, ReadFailure)
    assert (candidate.reason, candidate.os_error) == (SourceFailure.IO_ERROR, 5)
    assert len(closed) == 1


def test_mountinfo_fields_split_on_ascii_space_only(tmp_path: Path) -> None:
    # U+00A0 is not a field separator: a root path holding it must not shift the columns, or
    # the root line is missed and boot-disk-serial silently disappears.
    _write(
        tmp_path,
        "proc/self/mountinfo",
        "36 35 8:1 /a b / rw - ext4 /dev/sda1 rw\n"
        "37 36 9:9 / /mnt x rw - ext4 /dev/sdb1 rw\n"
        "38 36 7:7 / /with\\040space rw - ext4 /dev/sdc1 rw\n",
    )

    assert linux.root_device_number(LinuxRoot(str(tmp_path))) == "8:1"


@pytest.mark.parametrize("separator", [" ", " ", "　", "\x0b", "\x0c", "\x1f"])
def test_other_whitespace_in_a_mountinfo_line_is_not_a_separator(
    tmp_path: Path, separator: str
) -> None:
    # Joined with a non-ASCII-space "separator" the line has too few fields: no root line.
    _write(
        tmp_path, "proc/self/mountinfo", separator.join(["36", "35", "8:1", "/", "/", "rw"]) + "\n"
    )

    with pytest.raises(ReadFailure) as excinfo:
        linux.root_device_number(LinuxRoot(str(tmp_path)))
    assert excinfo.value.reason is SourceFailure.MISSING
