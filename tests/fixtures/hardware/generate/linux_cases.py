"""linux-udev.json cases and linux-tree/ manifests. Expectations are written by hand."""

import posixpath

U = lambda x: ("value", x)  # noqa: E731
M = ("reason", "missing")
P = ("reason", "placeholder")

NS1 = "3f2b8c1e-9d4a-4e6f-a1b2-c3d4e5f60718"
NS2 = "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11"


# ------------------------------------------------------------------ udev text

def udev(*lines, newline="\n", trailing=True):
    return newline.join(lines) + (newline if trailing else "")


HEAD = ("S:disk/by-id/ata-ACME_DISK_0001", "I:1234567", "E:ID_ATA=1", "E:ID_MODEL=ACME_DISK", "E:ID_BUS=ata")


def udev_cases():
    out = []

    def add(name, text, expect, note=None, interp=None):
        c = {"name": name, "text": text, "expect": {expect[0]: expect[1]}}
        if note:
            c["note"] = note
        if interp:
            c["interpretation"] = interp
        out.append(c)

    add("short_only", udev(*HEAD, "E:ID_SERIAL=ACME_DISK_VB12-abc", "E:ID_SERIAL_SHORT=VB12-abc"), U("VB12-abc"))
    add("scsi_only", udev(*HEAD, "E:ID_SCSI_SERIAL=SCSI-0042"), U("SCSI-0042"))
    add("both_short_first", udev("E:ID_SERIAL_SHORT=SHORT-1", "E:ID_SCSI_SERIAL=SCSI-1"), U("SHORT-1"))
    add("both_scsi_first_in_file", udev("E:ID_SCSI_SERIAL=SCSI-1", "E:ID_SERIAL_SHORT=SHORT-1"), U("SHORT-1"),
        "ID_SERIAL_SHORT has priority regardless of line order")
    add("both_scsi_first_with_noise", udev("S:x", "E:ID_SCSI_SERIAL=SCSI-2", "E:ID_MODEL=m", "E:ID_SERIAL_SHORT=SHORT-2", "I:5"),
        U("SHORT-2"))
    add("no_serial_keys", udev(*HEAD, "E:ID_SERIAL=ACME_DISK"), M, "ID_SERIAL alone is not a source")
    add("empty_text", "", M)
    add("only_newlines", "\n\n", M)
    add("key_missing_only_similar_keys", udev("E:ID_SERIAL_SHORT_X=nope", "E:ID_SERIAL_SHORTER=nope", "E:XID_SERIAL_SHORT=nope",
                                              "E:ID_SCSI_SERIAL_SHORT=nope", "E:ID_SCSI=nope"), M,
        "prefix and suffix near-misses of the key name must not match")
    add("key_wrong_case", udev("E:id_serial_short=abc", "E:Id_Scsi_Serial=abc"), M, "keys are case-sensitive")
    add("not_an_e_line", udev("S:ID_SERIAL_SHORT=abc", "I:ID_SERIAL_SHORT=abc", "W:E:ID_SERIAL_SHORT=abc",
                              " E:ID_SERIAL_SHORT=abc"), M, "only lines that start with E: count")
    add("no_trailing_newline", udev(*HEAD, "E:ID_SERIAL_SHORT=LAST-LINE", trailing=False), U("LAST-LINE"))
    add("crlf_line_endings", udev("E:ID_MODEL=m", "E:ID_SERIAL_SHORT=CRLF-1", newline="\r\n"), U("CRLF-1"),
        "the trailing CR is ASCII whitespace and is trimmed")
    add("value_trimmed", udev("E:ID_SERIAL_SHORT=   padded 1 \t"), U("padded 1"))
    add("value_with_equals", udev("E:ID_SERIAL_SHORT=a=b=c"), U("a=b=c"), "split at the first '=' only")
    add("value_case_preserved", udev("E:ID_SERIAL_SHORT=aBc-DEF-x"), U("aBc-DEF-x"))
    add("duplicate_key_first_line_wins", udev("E:ID_SERIAL_SHORT=FIRST", "E:ID_SERIAL_SHORT=SECOND"), U("FIRST"), None, ["I12"])
    add("control_char_inside", udev("E:ID_SERIAL_SHORT=AB\x01CD"), M, None, ["I7"])
    add("tab_inside", udev("E:ID_SERIAL_SHORT=AB\tCD"), M, None, ["I7"])
    add("del_inside", udev("E:ID_SERIAL_SHORT=AB\x7fCD"), M, None, ["I7"])
    add("whitespace_only_value", udev("E:ID_SERIAL_SHORT=    "), M, None, ["I12"])
    add("empty_value", udev("E:ID_SERIAL_SHORT="), M, None, ["I12"])
    add("empty_short_valid_scsi", udev("E:ID_SERIAL_SHORT=", "E:ID_SCSI_SERIAL=SCSI-OK"), U("SCSI-OK"),
        "an unusable first candidate falls through to the next", ["I12"])
    add("control_short_valid_scsi", udev("E:ID_SERIAL_SHORT=A\x02B", "E:ID_SCSI_SERIAL=SCSI-OK"), U("SCSI-OK"), None, ["I12"])
    add("placeholder_short_valid_scsi", udev("E:ID_SERIAL_SHORT=0", "E:ID_SCSI_SERIAL=SCSI-OK"), U("SCSI-OK"), None, ["I12"])
    add("placeholder_short_only", udev("E:ID_SERIAL_SHORT=None"), P)
    add("placeholder_scsi_only", udev("E:ID_SCSI_SERIAL=Not Specified"), P)
    add("placeholder_both", udev("E:ID_SERIAL_SHORT=0", "E:ID_SCSI_SERIAL=123456789"), P)
    add("both_unusable_mixed_reasons", udev("E:ID_SERIAL_SHORT=", "E:ID_SCSI_SERIAL=None"), M,
        "reason of the first existing candidate", ["I12"])
    add("both_unusable_mixed_reasons_reversed", udev("E:ID_SERIAL_SHORT=None", "E:ID_SCSI_SERIAL="), P,
        "reason of the first existing candidate", ["I12"])
    add("repeated_char_serial", udev("E:ID_SERIAL_SHORT=0000000000000000"), P)
    add("nearmiss_serial_passes", udev("E:ID_SERIAL_SHORT=0000000000000001"), U("0000000000000001"))
    add("ata_pair_swapped_kept", udev("E:ID_SERIAL_SHORT=3SZ9BN0K214365"), U("3SZ9BN0K214365"),
        "never un-swapped: kept exactly as the system returned it")
    add("nvme_style_serial", udev("S:disk/by-id/nvme-ACME_SSD_S4EVNX0M000001", "E:ID_MODEL=ACME SSD",
                                  "E:ID_SERIAL=ACME SSD_S4EVNX0M000001", "E:ID_SERIAL_SHORT=S4EVNX0M000001"), U("S4EVNX0M000001"))
    return out


# ------------------------------------------------------------------ tree builder

class Tree:
    def __init__(self, name, description):
        self.name = name
        self.description = description
        self.files = {}
        self.hex = {}
        self.links = {}
        self.dirs = set()
        self.expect = {}
        self.detect = []
        self.interp = []

    def f(self, path, text):
        assert path not in self.files and path not in self.links, path
        self.files[path] = text
        return self

    def fx(self, path, data):
        """A file whose content is given as raw bytes (non-ASCII, invalid UTF-8, NUL)."""
        assert path not in self.files and path not in self.links and path not in self.hex, path
        self.hex[path] = data.hex()
        return self

    def d(self, path):
        self.dirs.add(path)
        return self

    def link(self, path, abs_target):
        """Symlink whose target text is relative to the link's own directory (never absolute)."""
        assert path not in self.files and path not in self.links, path
        self.links[path] = posixpath.relpath(abs_target, posixpath.dirname(path))
        return self

    def want(self, label, res):
        self.expect[label] = {res[0]: res[1]}
        return self

    def det(self, name, expect, namespace=NS1, sources=None, allow=False, note=None):
        """expect: ('ok', source), ('err', [(source, reason), ...]), ('invalid-namespace',) or ('invalid-options',)."""
        self.detect.append({"name": name, "namespace": namespace, "sources": sources, "allow_os_install_ids": allow,
                            "_expect": expect, "note": note})
        return self

    def mark(self, *ids):
        self.interp.extend(ids)
        return self


def mountinfo(root_dev, extra_before=(), extra_after=()):
    """A realistic file. The /boot line carries '/' as its *root* field on purpose: a lookup that
    greps for ' / ' instead of reading the mount-point field picks the wrong line."""
    lines = list(extra_before) + [
        "22 28 0:21 / /sys rw,nosuid,nodev,noexec,relatime shared:7 - sysfs sysfs rw",
        "23 28 0:22 / /proc rw,nosuid,nodev,noexec,relatime shared:12 - proc proc rw",
        "28 1 %s / / rw,relatime shared:1 - ext4 /dev/root rw,errors=remount-ro" % root_dev,
        "41 28 8:99 / /boot rw,relatime shared:30 - ext4 /dev/sdz9 rw",
        "42 28 8:98 /sub /mnt/with\\040space rw,relatime shared:31 - ext4 /dev/sdz8 rw",
        "43 28 8:97 /var/lib/x /srv rw,relatime - ext4 /dev/sdz7 rw",
    ] + list(extra_after)
    return "\n".join(lines) + "\n"


PCI = "sys/devices/pci0000:00/0000:00:1f.2/ata1/host0/target0:0:0/0:0:0:0/block"


def add_disk(t, name, majmin, base=None):
    base = base or PCI
    path = "%s/%s" % (base, name)
    t.f(path + "/dev", majmin + "\n").f(path + "/size", "209715200\n").d(path + "/slaves")
    t.link("sys/dev/block/" + majmin, path)
    return path


def add_part(t, disk_path, name, majmin, number):
    path = "%s/%s" % (disk_path, name)
    t.f(path + "/dev", majmin + "\n").f(path + "/partition", "%d\n" % number)
    t.link("sys/dev/block/" + majmin, path)
    return path


def add_dm(t, name, majmin, slave_paths, kind="dm"):
    path = "sys/devices/virtual/block/" + name
    t.f(path + "/dev", majmin + "\n")
    if kind == "dm":
        t.f(path + "/dm/name", "vg0-" + name + "\n").f(path + "/dm/uuid", "LVM-" + name + "\n")
    else:
        t.f(path + "/md/level", "raid1\n").f(path + "/md/array_state", "clean\n")
    t.d(path + "/slaves")
    for sp in slave_paths:
        t.link("%s/slaves/%s" % (path, posixpath.basename(sp)), sp)
    t.link("sys/dev/block/" + majmin, path)
    return path


def put_udev(t, majmin, *lines):
    t.f("run/udev/data/b" + majmin, udev(*HEAD, *lines))


def disk_trees():
    out = []

    t = Tree("disk-plain-udev", "Root on a partition of a SCSI/ATA disk; udev reports ID_SERIAL_SHORT.")
    d = add_disk(t, "sda", "8:0")
    add_part(t, d, "sda1", "8:1", 1)
    t.f("proc/self/mountinfo", mountinfo("8:1"))
    put_udev(t, "8:0", "E:ID_SERIAL=ACME_DISK_VB12-abc", "E:ID_SERIAL_SHORT=VB12-abc")
    t.want("boot-disk-serial", U("VB12-abc")).det("default", ("ok", "boot-disk-serial"))
    out.append(t)

    t = Tree("disk-whole-disk-root", "Root filesystem directly on a whole disk (no partition table): partition handling must not apply.")
    d = add_disk(t, "sdb", "8:16")
    t.f("proc/self/mountinfo", mountinfo("8:16"))
    put_udev(t, "8:16", "E:ID_SERIAL_SHORT=WHOLE-DISK-1")
    t.want("boot-disk-serial", U("WHOLE-DISK-1"))
    out.append(t)

    t = Tree("disk-scsi-serial-only", "udev has ID_SCSI_SERIAL and no ID_SERIAL_SHORT.")
    d = add_disk(t, "sda", "8:0")
    add_part(t, d, "sda1", "8:1", 1)
    t.f("proc/self/mountinfo", mountinfo("8:1"))
    put_udev(t, "8:0", "E:ID_SCSI_SERIAL=SCSI-0042")
    t.want("boot-disk-serial", U("SCSI-0042"))
    out.append(t)

    t = Tree("disk-short-beats-scsi", "Both keys present, ID_SCSI_SERIAL first in the file.")
    d = add_disk(t, "sda", "8:0")
    add_part(t, d, "sda1", "8:1", 1)
    t.f("proc/self/mountinfo", mountinfo("8:1"))
    put_udev(t, "8:0", "E:ID_SCSI_SERIAL=SCSI-1", "E:ID_SERIAL_SHORT=SHORT-1")
    t.want("boot-disk-serial", U("SHORT-1"))
    out.append(t)

    t = Tree("disk-vmware-no-serial", "The staging case: udev data exists but the virtual disk has no serial keys.")
    d = add_disk(t, "sda", "8:0")
    add_part(t, d, "sda2", "8:2", 2)
    t.f("proc/self/mountinfo", mountinfo("8:2"))
    put_udev(t, "8:0", "E:ID_MODEL=Virtual_disk", "E:ID_SERIAL=Virtual_disk")
    t.want("boot-disk-serial", M)
    out.append(t)

    t = Tree("disk-container-overlay", "Container: the root is an overlay on an anonymous device, no block node, no udev.")
    t.f("proc/self/mountinfo", "1 0 0:48 / / rw,relatime - overlay overlay rw,lowerdir=/l,upperdir=/u,workdir=/w\n"
        "22 1 0:21 / /sys ro,nosuid - sysfs sysfs ro\n23 1 0:22 / /proc rw - proc proc rw\n")
    t.d("sys/dev/block")
    t.want("boot-disk-serial", M)
    out.append(t)

    t = Tree("disk-mountinfo-missing", "No /proc/self/mountinfo at all.")
    t.d("sys/dev/block")
    t.want("boot-disk-serial", M)
    out.append(t)

    t = Tree("disk-mountinfo-no-root-line", "mountinfo without any line whose mount point is /.")
    d = add_disk(t, "sda", "8:0")
    t.f("proc/self/mountinfo", "22 28 0:21 / /sys rw - sysfs sysfs rw\n41 28 8:0 / /boot rw - ext4 /dev/sda rw\n")
    put_udev(t, "8:0", "E:ID_SERIAL_SHORT=SHOULD-NOT-BE-USED")
    t.want("boot-disk-serial", M)
    out.append(t)

    t = Tree("disk-root-line-last-wins", "Initramfs rootfs line first, real root afterwards: the topmost (last) / line is used.")
    d = add_disk(t, "sda", "8:0")
    add_part(t, d, "sda1", "8:1", 1)
    dz = add_disk(t, "sdc", "8:32")
    t.f("proc/self/mountinfo", mountinfo("8:1", extra_before=["1 0 8:32 / / rw - rootfs rootfs rw"]))
    put_udev(t, "8:0", "E:ID_SERIAL_SHORT=REAL-ROOT-DISK")
    put_udev(t, "8:32", "E:ID_SERIAL_SHORT=EARLY-ROOTFS-DISK")
    t.want("boot-disk-serial", U("REAL-ROOT-DISK")).mark("I14")
    out.append(t)

    t = Tree("disk-block-node-missing", "mountinfo names 8:1 but /sys/dev/block/8:1 does not exist.")
    t.f("proc/self/mountinfo", mountinfo("8:1")).d("sys/dev/block")
    t.want("boot-disk-serial", M)
    out.append(t)

    t = Tree("disk-lvm-over-partition", "Root on an LVM logical volume whose PV is partition sda3.")
    d = add_disk(t, "sda", "8:0")
    p3 = add_part(t, d, "sda3", "8:3", 3)
    add_part(t, d, "sda1", "8:1", 1)
    add_dm(t, "dm-0", "253:0", [p3])
    t.f("proc/self/mountinfo", mountinfo("253:0"))
    put_udev(t, "8:0", "E:ID_SERIAL_SHORT=LVM-DISK-1")
    t.want("boot-disk-serial", U("LVM-DISK-1")).det("default", ("ok", "boot-disk-serial"))
    out.append(t)

    t = Tree("disk-dmcrypt-over-lvm", "dm-crypt on top of an LVM logical volume on partition sda3: two dm hops.")
    d = add_disk(t, "sda", "8:0")
    p3 = add_part(t, d, "sda3", "8:3", 3)
    lv = add_dm(t, "dm-0", "253:0", [p3])
    add_dm(t, "dm-1", "253:1", [lv])
    t.f("proc/self/mountinfo", mountinfo("253:1"))
    put_udev(t, "8:0", "E:ID_SERIAL_SHORT=CRYPT-DISK-1")
    t.want("boot-disk-serial", U("CRYPT-DISK-1"))
    out.append(t)

    t = Tree("disk-raid1-two-slaves", "md RAID1 over sdb1 and sda1: the slave that sorts first (sda1) decides.")
    da = add_disk(t, "sda", "8:0")
    db = add_disk(t, "sdb", "8:16")
    pa = add_part(t, da, "sda1", "8:1", 1)
    pb = add_part(t, db, "sdb1", "8:17", 1)
    add_dm(t, "md0", "9:0", [pb, pa], kind="md")
    t.f("proc/self/mountinfo", mountinfo("9:0"))
    put_udev(t, "8:0", "E:ID_SERIAL_SHORT=RAID-SDA-1")
    put_udev(t, "8:16", "E:ID_SERIAL_SHORT=RAID-SDB-1")
    t.want("boot-disk-serial", U("RAID-SDA-1"))
    out.append(t)

    t = Tree("disk-raid1-bytewise-not-numeric", "RAID1 over nvme2n1p2 and nvme10n1p2: bytewise order picks nvme10n1p2 ('1' < '2'); a natural sort would not.")
    base2 = "sys/devices/pci0000:00/0000:00:1d.0/0000:3d:00.0/nvme/nvme2"
    base10 = "sys/devices/pci0000:00/0000:00:1d.1/0000:3e:00.0/nvme/nvme10"
    d2 = add_disk(t, "nvme2n1", "259:0", base2)
    d10 = add_disk(t, "nvme10n1", "259:5", base10)
    p2 = add_part(t, d2, "nvme2n1p2", "259:2", 2)
    p10 = add_part(t, d10, "nvme10n1p2", "259:7", 2)
    add_dm(t, "md0", "9:0", [p2, p10], kind="md")
    t.f("proc/self/mountinfo", mountinfo("9:0"))
    put_udev(t, "259:0", "E:ID_SERIAL_SHORT=NVME2-SERIAL")
    put_udev(t, "259:5", "E:ID_SERIAL_SHORT=NVME10-SERIAL")
    t.want("boot-disk-serial", U("NVME10-SERIAL"))
    out.append(t)

    t = Tree("disk-lvm-multi-pv", "LVM with two PVs, vdc1 and vdb3: the first sorting slave (vdb3) decides.")
    base = "sys/devices/pci0000:00/0000:00:05.0/virtio1/block"
    db = add_disk(t, "vdb", "252:16", base)
    dc = add_disk(t, "vdc", "252:32", base)
    pb = add_part(t, db, "vdb3", "252:19", 3)
    pc = add_part(t, dc, "vdc1", "252:33", 1)
    add_dm(t, "dm-0", "253:0", [pc, pb])
    t.f("proc/self/mountinfo", mountinfo("253:0"))
    put_udev(t, "252:16", "E:ID_SERIAL_SHORT=VDB-SERIAL")
    put_udev(t, "252:32", "E:ID_SERIAL_SHORT=VDC-SERIAL")
    t.want("boot-disk-serial", U("VDB-SERIAL"))
    out.append(t)

    t = Tree("disk-dm-without-slaves", "A dm device with an empty slaves directory.")
    add_dm(t, "dm-0", "253:0", [])
    t.f("proc/self/mountinfo", mountinfo("253:0"))
    t.want("boot-disk-serial", M)
    out.append(t)

    # ---- NVMe
    nvme_base = "sys/devices/pci0000:00/0000:00:1d.0/0000:3d:00.0/nvme/nvme0"

    def nvme_tree(name, desc, serial_file, udev_lines):
        t = Tree(name, desc)
        d = add_disk(t, "nvme0n1", "259:0", nvme_base)
        add_part(t, d, "nvme0n1p1", "259:1", 1)
        add_part(t, d, "nvme0n1p2", "259:2", 2)
        t.f("proc/self/mountinfo", mountinfo("259:2"))
        t.link("sys/class/nvme/nvme0", nvme_base)
        if serial_file is not None:
            t.f(nvme_base + "/serial", serial_file)
        if udev_lines is not None:
            put_udev(t, "259:0", *udev_lines)
        return t

    t = nvme_tree("disk-nvme-no-udev", "NVMe root without any udev data: /sys/class/nvme/nvme0/serial (space padded).",
                  "S4EVNX0M000001      \n", None)
    t.want("boot-disk-serial", U("S4EVNX0M000001"))
    out.append(t)
    t = nvme_tree("disk-nvme-udev-wins", "udev has a serial and the sysfs file differs: udev is read first.",
                  "SYSFS-SERIAL\n", ["E:ID_SERIAL_SHORT=UDEV-SERIAL"])
    t.want("boot-disk-serial", U("UDEV-SERIAL"))
    out.append(t)
    t = nvme_tree("disk-nvme-udev-without-serial", "udev data without serial keys, so the NVMe sysfs serial is used.",
                  "SYSFS-ONLY\n", ["E:ID_MODEL=ACME_SSD"])
    t.want("boot-disk-serial", U("SYSFS-ONLY"))
    out.append(t)
    t = nvme_tree("disk-nvme-neither", "NVMe disk with no udev serial and no sysfs serial file.", None, ["E:ID_MODEL=ACME_SSD"])
    t.want("boot-disk-serial", M)
    out.append(t)
    t = nvme_tree("disk-nvme-sysfs-placeholder", "Only the sysfs serial exists and it is a placeholder.", "0000000000000000\n", None)
    t.want("boot-disk-serial", P)
    out.append(t)
    t = nvme_tree("disk-nvme-udev-placeholder-sysfs-valid", "udev serial is a placeholder, sysfs serial is valid: falls through.",
                  "SYSFS-GOOD\n", ["E:ID_SERIAL_SHORT=None"])
    t.want("boot-disk-serial", U("SYSFS-GOOD")).mark("I12")
    out.append(t)

    t = Tree("disk-udev-short-placeholder-scsi-valid", "ID_SERIAL_SHORT is a placeholder and ID_SCSI_SERIAL is valid.")
    d = add_disk(t, "sda", "8:0")
    add_part(t, d, "sda1", "8:1", 1)
    t.f("proc/self/mountinfo", mountinfo("8:1"))
    put_udev(t, "8:0", "E:ID_SERIAL_SHORT=0", "E:ID_SCSI_SERIAL=SCSI-OK")
    t.want("boot-disk-serial", U("SCSI-OK")).mark("I12")
    out.append(t)

    t = Tree("disk-udev-placeholder-only", "The only serial key holds a placeholder.")
    d = add_disk(t, "sda", "8:0")
    add_part(t, d, "sda1", "8:1", 1)
    t.f("proc/self/mountinfo", mountinfo("8:1"))
    put_udev(t, "8:0", "E:ID_SERIAL_SHORT=To Be Filled By O.E.M.")
    t.want("boot-disk-serial", P).det("default-falls-through-to-nothing", ("err", [("boot-disk-serial", "placeholder"), ("permanent-mac", "missing")]))
    out.append(t)
    return out
