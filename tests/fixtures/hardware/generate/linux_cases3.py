"""Additional linux-tree manifests: device-chain markers, NVMe names, the hop bound, byte-level files,
and detect validation."""

from linux_cases import M, NS1, NS2, P, U, Tree, add_disk, add_dm, add_part, mountinfo, put_udev
from linux_cases2 import Nics

NVME_BASE = "sys/devices/pci0000:00/0000:00:1d.0/0000:3d:00.0/nvme/nvme0"
VBASE = "sys/devices/pci0000:00/0000:00:05.0/virtio1/block"


def udev_text(*lines):
    return "\n".join(("E:ID_MODEL=ACME",) + lines) + "\n"


def marker_trees():
    out = []

    def tree(name, desc):
        t = Tree(name, desc)
        out.append(t)
        return t

    t = tree("disk-plain-disk-named-like-md", "A plain disk called md-plain has no md/ marker directory: it is not an md device "
             "(detection is by marker, not by name).")
    d = add_disk(t, "md-plain", "8:0")
    t.f("proc/self/mountinfo", mountinfo("8:0"))
    put_udev(t, "8:0", "E:ID_SERIAL_SHORT=MD-NAMED-PLAIN")
    t.want("boot-disk-serial", U("MD-NAMED-PLAIN")).mark("I15")

    t = tree("disk-plain-disk-named-like-dm", "A plain disk called dm-fake has no dm/ marker directory.")
    add_disk(t, "dm-fake", "8:0")
    t.f("proc/self/mountinfo", mountinfo("8:0"))
    put_udev(t, "8:0", "E:ID_SERIAL_SHORT=DM-NAMED-PLAIN")
    t.want("boot-disk-serial", U("DM-NAMED-PLAIN")).mark("I15")

    t = tree("disk-dm-device-with-unusual-name", "A dm device whose name is not dm-N is recognised by its dm/ directory.")
    d = add_disk(t, "sda", "8:0")
    p3 = add_part(t, d, "sda3", "8:3", 3)
    add_dm(t, "crypt-root", "253:0", [p3])
    t.f("proc/self/mountinfo", mountinfo("253:0"))
    put_udev(t, "8:0", "E:ID_SERIAL_SHORT=UNUSUAL-DM-NAME")
    t.want("boot-disk-serial", U("UNUSUAL-DM-NAME")).mark("I15")

    t = tree("disk-md-device-with-unusual-name", "An md device whose name is not mdN is recognised by its md/ directory.")
    da = add_disk(t, "sda", "8:0")
    db = add_disk(t, "sdb", "8:16")
    pa = add_part(t, da, "sda1", "8:1", 1)
    pb = add_part(t, db, "sdb1", "8:17", 1)
    add_dm(t, "raid-root", "9:0", [pb, pa], kind="md")
    t.f("proc/self/mountinfo", mountinfo("9:0"))
    put_udev(t, "8:0", "E:ID_SERIAL_SHORT=UNUSUAL-MD-A")
    put_udev(t, "8:16", "E:ID_SERIAL_SHORT=UNUSUAL-MD-B")
    t.want("boot-disk-serial", U("UNUSUAL-MD-A")).mark("I15")

    t = tree("disk-partition-recognised-by-file-not-name", "A partition called data (it has a partition file) resolves to its parent; "
             "a name-based check would treat it as a disk and read the wrong udev file.")
    d = add_disk(t, "sda", "8:0")
    add_part(t, d, "data", "8:7", 7)
    t.f("proc/self/mountinfo", mountinfo("8:7"))
    put_udev(t, "8:0", "E:ID_SERIAL_SHORT=PARENT-DISK-SERIAL")
    put_udev(t, "8:7", "E:ID_SERIAL_SHORT=WRONG-PARTITION-UDEV")
    t.want("boot-disk-serial", U("PARENT-DISK-SERIAL")).mark("I15")

    t = tree("disk-whole-nvme-disk-name-ends-in-digit", "Root directly on nvme0n1 (no partition): a name that ends in a digit is not a partition.")
    d = add_disk(t, "nvme0n1", "259:0", NVME_BASE)
    t.f("proc/self/mountinfo", mountinfo("259:0"))
    put_udev(t, "259:0", "E:ID_SERIAL_SHORT=WHOLE-NVME-1")
    t.want("boot-disk-serial", U("WHOLE-NVME-1")).mark("I15")

    t = tree("disk-whole-mmcblk-disk", "Root directly on mmcblk0.")
    add_disk(t, "mmcblk0", "179:0", "sys/devices/platform/soc/mmc_host/mmc0/mmc0:0001/block")
    t.f("proc/self/mountinfo", mountinfo("179:0"))
    put_udev(t, "179:0", "E:ID_SERIAL_SHORT=MMC-WHOLE-1")
    t.want("boot-disk-serial", U("MMC-WHOLE-1")).mark("I15")

    t = tree("disk-mmcblk-partition", "Root on mmcblk0p2 (partition name has a p before the number).")
    d = add_disk(t, "mmcblk0", "179:0", "sys/devices/platform/soc/mmc_host/mmc0/mmc0:0001/block")
    add_part(t, d, "mmcblk0p2", "179:2", 2)
    t.f("proc/self/mountinfo", mountinfo("179:2"))
    put_udev(t, "179:0", "E:ID_SERIAL_SHORT=MMC-PART-1")
    put_udev(t, "179:2", "E:ID_SERIAL_SHORT=WRONG-MMC-PARTITION")
    t.want("boot-disk-serial", U("MMC-PART-1")).mark("I15")

    # ---- the 32-step bound
    def chain(name, desc, dm_count, expect):
        t = Tree(name, desc)
        d = add_disk(t, "sda", "8:0")
        p = add_part(t, d, "sda3", "8:3", 3)
        below = p
        for i in range(dm_count):
            below = add_dm(t, "dm-%d" % i, "253:%d" % i, [below])
        t.f("proc/self/mountinfo", mountinfo("253:%d" % (dm_count - 1)))
        put_udev(t, "8:0", "E:ID_SERIAL_SHORT=CHAIN-DISK")
        t.want("boot-disk-serial", expect).mark("I15")
        out.append(t)
        return t

    chain("disk-chain-31-dm-devices-is-32-steps", "31 stacked dm devices over a partition: 31 + 1 = 32 steps, the maximum.", 31,
          U("CHAIN-DISK"))
    chain("disk-chain-32-dm-devices-is-33-steps", "32 stacked dm devices over a partition: 33 steps, over the bound: io-error.", 32,
          ("reason", "io-error"))
    t = tree("disk-dm-slave-loop", "A dm device whose only slave is itself: the walk is bounded and ends in io-error.")
    path = "sys/devices/virtual/block/dm-0"
    add_dm(t, "dm-0", "253:0", [path])
    t.f("proc/self/mountinfo", mountinfo("253:0"))
    t.want("boot-disk-serial", ("reason", "io-error")).mark("I15")
    t.det("default-io-error-listed", ("err", [("boot-disk-serial", "io-error"), ("permanent-mac", "missing")]))

    t = tree("disk-dm-two-device-loop", "Two dm devices that list each other as slave.")
    p0 = "sys/devices/virtual/block/dm-0"
    p1 = "sys/devices/virtual/block/dm-1"
    add_dm(t, "dm-0", "253:0", [p1])
    add_dm(t, "dm-1", "253:1", [p0])
    t.f("proc/self/mountinfo", mountinfo("253:0"))
    t.want("boot-disk-serial", ("reason", "io-error")).mark("I15")

    # ---- NVMe names
    def nvme(name, desc, disk_name, base, serials, root_part=None):
        t = Tree(name, desc)
        d = add_disk(t, disk_name, "259:0", base)
        mm = "259:0"
        if root_part:
            add_part(t, d, root_part, "259:2", 2)
            mm = "259:2"
        t.f("proc/self/mountinfo", mountinfo(mm))
        for ctrl, (loc, text) in serials.items():
            t.f(loc + "/serial", text).link("sys/class/nvme/" + ctrl, loc)
        out.append(t)
        return t

    t = nvme("nvme-multipath-hidden-name-is-missing", "Native multipath path device nvme0c1n1: no controller can be derived, "
             "so the NVMe sysfs fallback does not apply (a serial file exists for nvme0).",
             "nvme0c1n1", "sys/devices/pci0000:00/0000:00:1d.0/0000:3d:00.0/nvme/nvme0",
             {"nvme0": ("sys/devices/pci0000:00/0000:00:1d.0/0000:3d:00.0/nvme/nvme0", "MUST-NOT-BE-USED\n")})
    t.want("boot-disk-serial", M).mark("I17")
    t = nvme("nvme-multipath-hidden-name-partition-is-missing", "Same, root on a partition of nvme0c1n1.", "nvme0c1n1",
             "sys/devices/pci0000:00/0000:00:1d.0/0000:3d:00.0/nvme/nvme0",
             {"nvme0": ("sys/devices/pci0000:00/0000:00:1d.0/0000:3d:00.0/nvme/nvme0", "MUST-NOT-BE-USED\n")}, "nvme0c1n1p2")
    t.want("boot-disk-serial", M).mark("I17")
    t = nvme("nvme-controller-from-name-not-parent-directory", "Namespace nvme1n1 lives under nvme-subsys1 (multipath layout): the "
             "controller is nvme1, derived from the disk name, not from the parent directory name.",
             "nvme1n1", "sys/devices/virtual/nvme-subsystem/nvme-subsys1",
             {"nvme1": ("sys/devices/pci0000:00/0000:00:1d.0/0000:3d:00.0/nvme/nvme1", "CTRL1-SERIAL\n"),
              "nvme-subsys1": ("sys/devices/virtual/nvme-subsystem/nvme-subsys1", "WRONG-SUBSYS-SERIAL\n")})
    t.want("boot-disk-serial", U("CTRL1-SERIAL")).mark("I17")
    t = nvme("nvme-two-digit-controller-number", "nvme10n2 uses controller nvme10, not nvme1.", "nvme10n2",
             "sys/devices/pci0000:00/0000:00:1d.1/0000:3e:00.0/nvme/nvme10",
             {"nvme10": ("sys/devices/pci0000:00/0000:00:1d.1/0000:3e:00.0/nvme/nvme10", "TEN-SERIAL\n"),
              "nvme1": ("sys/devices/pci0000:00/0000:00:1d.2/0000:3f:00.0/nvme/nvme1", "ONE-SERIAL\n")})
    t.want("boot-disk-serial", U("TEN-SERIAL")).mark("I17")
    t = nvme("nvme-partition-of-two-digit-controller", "Root on nvme12n1p3: controller nvme12.", "nvme12n1",
             "sys/devices/pci0000:00/0000:00:1d.1/0000:3e:00.0/nvme/nvme12",
             {"nvme12": ("sys/devices/pci0000:00/0000:00:1d.1/0000:3e:00.0/nvme/nvme12", "TWELVE-SERIAL\n"),
              "nvme1": ("sys/devices/pci0000:00/0000:00:1d.2/0000:3f:00.0/nvme/nvme1", "ONE-SERIAL\n")}, "nvme12n1p3")
    t.want("boot-disk-serial", U("TWELVE-SERIAL")).mark("I17")
    t = nvme("nvme-non-nvme-name-never-reads-nvme-class", "A disk called vda has no NVMe fallback even if /sys/class/nvme/nvme0 exists.",
             "vda", VBASE, {"nvme0": ("sys/devices/pci0000:00/0000:00:1d.0/0000:3d:00.0/nvme/nvme0", "MUST-NOT-BE-USED\n")})
    t.want("boot-disk-serial", M).mark("I17")
    return out


def byte_trees():
    out = []

    def tree(name, desc):
        t = Tree(name, desc)
        out.append(t)
        return t

    def mid(name, desc, data, expect):
        t = tree(name, desc)
        t.fx("etc/machine-id", data)
        t.want("os-machine-id", expect).mark("I7")
        return t

    good = b"0123456789abcdef0123456789abcdef"
    mid("machine-id-nul-trailing", "A NUL after the id (a C-string reader would see a valid id).", good + b"\x00\n", M)
    mid("machine-id-nul-inside", "A NUL inside the id.", good[:10] + b"\x00" + good[10:] + b"\n", M)
    mid("machine-id-invalid-utf8", "Invalid UTF-8 bytes in the id.", good[:8] + b"\xff\xfe" + good[10:] + b"\n", M)
    mid("machine-id-nbsp-edges-not-trimmed", "NBSP (U+00A0) around the id is not ASCII whitespace and is not trimmed.",
        b"\xc2\xa0" + good + b"\xc2\xa0\n", M)
    mid("machine-id-utf8-bom", "A UTF-8 byte-order mark before the id.", b"\xef\xbb\xbf" + good + b"\n", M)
    mid("machine-id-ideographic-space", "U+3000 after the id.", good + "　\n".encode("utf-8"), M)
    mid("machine-id-uppercase-i-ascii-fold", "ASCII-only case folding: I becomes i (never the Turkish dotless i).",
        b"ID-0A1B-TITLE\n", U("id-0a1b-title"))
    mid("machine-id-crlf-and-padding", "CRLF and spaces around a valid id.", b" \t" + good.upper() + b" \r\n", U(good.decode()))

    t = tree("machine-id-first-file-bytes-bad-falls-through", "/etc/machine-id has a NUL (unusable); the dbus copy is valid.")
    t.fx("etc/machine-id", good + b"\x00").f("var/lib/dbus/machine-id", "fedcba9876543210fedcba9876543210\n")
    t.want("os-machine-id", U("fedcba9876543210fedcba9876543210")).mark("I12", "I7")

    t = tree("dmi-serial-non-ascii-falls-through", "Non-ASCII system serial; the board serial is valid.")
    t.fx("sys/class/dmi/id/product_serial", b"S\xc3\xa9r-1\n").f("sys/class/dmi/id/board_serial", "B-OK-1\n")
    t.want("smbios-serial", U("B-OK-1")).mark("I12", "I7")
    t = tree("dmi-serial-nul-falls-through", "NUL inside the system serial; the board serial is valid.")
    t.fx("sys/class/dmi/id/product_serial", b"AB\x00CD\n").f("sys/class/dmi/id/board_serial", "B-OK-2\n")
    t.want("smbios-serial", U("B-OK-2")).mark("I12", "I7")
    t = tree("dmi-uuid-bom-prefixed-is-missing", "product_uuid with a UTF-8 BOM is not a UUID.")
    t.fx("sys/class/dmi/id/product_uuid", b"\xef\xbb\xbf4c4c4544-0042-3510-8039-b7c04f594d32\n")
    t.want("smbios-system-uuid", M).mark("I10")
    t = tree("dmi-uuid-non-ascii-digits-is-missing", "Arabic-indic digits are not hex digits.")
    t.fx("sys/class/dmi/id/product_uuid", "٠١٢٣٤٥٦٧-0042-3510-8039-b7c04f594d32\n".encode("utf-8"))
    t.want("smbios-system-uuid", M).mark("I10")

    def udev_tree(name, desc, data, expect, interp=("I7",)):
        t = tree(name, desc)
        d = add_disk(t, "sda", "8:0")
        add_part(t, d, "sda1", "8:1", 1)
        t.f("proc/self/mountinfo", mountinfo("8:1"))
        t.fx("run/udev/data/b8:0", data)
        t.want("boot-disk-serial", expect).mark(*interp)
        return t

    udev_tree("disk-udev-invalid-utf8-elsewhere-is-fine", "Invalid UTF-8 in an unrelated udev line must not discard the file.",
              b"E:ID_MODEL=caf\xe9\xff\nE:ID_SERIAL_SHORT=OK-SERIAL-1\n", U("OK-SERIAL-1"))
    udev_tree("disk-udev-non-ascii-elsewhere-is-fine", "Non-ASCII in an unrelated udev line.",
              "E:ID_MODEL=café ☃\nE:ID_SERIAL_SHORT=OK-SERIAL-2\n".encode("utf-8"), U("OK-SERIAL-2"))
    udev_tree("disk-udev-nul-in-serial", "NUL inside the serial value.", b"E:ID_SERIAL_SHORT=AB\x00CD\n", M)
    udev_tree("disk-udev-non-ascii-short-falls-to-scsi", "Non-ASCII ID_SERIAL_SHORT is unusable; ID_SCSI_SERIAL is valid.",
              "E:ID_SERIAL_SHORT=café\nE:ID_SCSI_SERIAL=SCSI-FALLBACK\n".encode("utf-8"), U("SCSI-FALLBACK"), ("I7", "I12"))
    udev_tree("disk-udev-lone-cr-is-not-a-line-end", "A lone CR does not end a line, so the second key is not at a line start.",
              b"E:ID_MODEL=m\rE:ID_SERIAL_SHORT=HIDDEN\n", M, ("I7", "I26"))
    udev_tree("disk-udev-unicode-line-separator-is-not-a-line-end", "U+2028 does not end a line.",
              "E:ID_MODEL=m E:ID_SERIAL_SHORT=HIDDEN\n".encode("utf-8"), M, ("I7", "I26"))
    return out


def detect_validation_trees():
    """Existing trees gain no-read validation entries; these are standalone trees for the same purpose."""
    out = []
    t = Tree("detect-invalid-inputs-with-readable-machine", "A fully readable machine: invalid namespace or options are still refused, "
             "and an unusable machine with an invalid namespace reports the namespace, not NoUsableSource.")
    d = add_disk(t, "sda", "8:0")
    add_part(t, d, "sda1", "8:1", 1)
    t.f("proc/self/mountinfo", mountinfo("8:1"))
    put_udev(t, "8:0", "E:ID_SERIAL_SHORT=READABLE-1")
    Nics(t).add("eth0", "52:54:00:12:34:56", "0")
    t.f("etc/machine-id", "6a1b2c3d4e5f60718293a4b5c6d7e8f9\n")
    t.det("uppercase-namespace", ("invalid-namespace",), namespace=NS1.upper())
    t.det("slug-namespace", ("invalid-namespace",), namespace="acme-corp")
    t.det("empty-namespace", ("invalid-namespace",), namespace="")
    t.det("os-id-pin-without-opt-in", ("invalid-options",), sources=["os-machine-id"])
    t.det("empty-pin", ("invalid-options",), sources=[])
    t.det("duplicate-pin", ("invalid-options",), sources=["permanent-mac", "permanent-mac"])
    t.det("unknown-pin", ("invalid-options",), sources=["disk"])
    t.det("valid-default", ("ok", "boot-disk-serial"))
    out.append(t)
    t = Tree("detect-invalid-namespace-on-unusable-machine", "Nothing is readable: an invalid namespace must still win over NoUsableSource.")
    t.d("sys/class")
    t.det("uppercase-namespace", ("invalid-namespace",), namespace=NS1.upper())
    t.det("valid-namespace", ("err", [("boot-disk-serial", "missing"), ("permanent-mac", "missing")]))
    out.append(t)
    return out


def udev_byte_cases():
    """linux-udev.json additions. `text` is a JSON string (taken as its UTF-8 bytes); `text_hex` is raw bytes."""
    out = []

    def add(name, expect, note=None, interp=("I7",), text=None, raw=None):
        c = {"name": name}
        if raw is not None:
            c["text_hex"] = raw.hex()
        else:
            c["text"] = text
        c["expect"] = {expect[0]: expect[1]}
        if note:
            c["note"] = note
        if interp:
            c["interpretation"] = list(interp)
        out.append(c)

    add("lone_cr_is_not_a_line_end_hides_key", M, "split on LF only: the key is not at the start of a line", ("I26",),
        text="E:ID_MODEL=m\rE:ID_SERIAL_SHORT=HIDDEN\n")
    add("lone_cr_inside_value_is_control_char", M, "E:ID_SERIAL_SHORT=AB\\rE:ID_SCSI_SERIAL=XY: one line, inner CR", ("I26",),
        text="E:ID_SERIAL_SHORT=AB\rE:ID_SCSI_SERIAL=XY\n")
    add("cr_only_file_is_one_line", M, None, ("I26",), text="E:ID_SERIAL_SHORT=ABC\rE:ID_MODEL=m\r")
    add("cr_only_endings_second_key_hidden", M, None, ("I26",), text="E:ID_MODEL=m\rE:ID_SCSI_SERIAL=SCSI-HIDDEN\r")
    add("vertical_tab_is_not_a_line_end", M, None, ("I26",), text="E:ID_MODEL=m\x0bE:ID_SERIAL_SHORT=HIDDEN\n")
    add("form_feed_is_not_a_line_end", M, None, ("I26",), text="E:ID_MODEL=m\x0cE:ID_SERIAL_SHORT=HIDDEN\n")
    add("file_separator_1c_is_not_a_line_end", M, None, ("I26",), text="E:ID_MODEL=m\x1cE:ID_SERIAL_SHORT=HIDDEN\n")
    add("record_separator_1e_is_not_a_line_end", M, None, ("I26",), text="E:ID_MODEL=m\x1eE:ID_SERIAL_SHORT=HIDDEN\n")
    add("unicode_line_separator_2028_is_not_a_line_end", M, None, ("I26",), text="E:ID_MODEL=m E:ID_SERIAL_SHORT=HIDDEN\n")
    add("unicode_paragraph_separator_2029_is_not_a_line_end", M, None, ("I26",), text="E:ID_MODEL=m E:ID_SERIAL_SHORT=HIDDEN\n")
    add("nel_u0085_is_not_a_line_end", M, None, ("I26",), text="E:ID_MODEL=m\u0085E:ID_SERIAL_SHORT=HIDDEN\n")
    add("raw_byte_0x85_is_not_a_line_end", M, None, ("I26",), raw=b"E:ID_MODEL=m\x85E:ID_SERIAL_SHORT=HIDDEN\n")
    add("unicode_line_separator_inside_value", M, "non-ASCII byte in the value", text="E:ID_SERIAL_SHORT=AB CD\n")
    add("lf_still_ends_lines_after_odd_bytes", U("VISIBLE-1"), None, ("I26",),
        raw=b"E:ID_MODEL=m\r\x0b\x0c\xe2\x80\xa8\n" b"E:ID_SERIAL_SHORT=VISIBLE-1\n")
    add("nul_inside_value", M, "a C-string reader would see AB", raw=b"E:ID_SERIAL_SHORT=AB\x00CD\n")
    add("nul_after_value", M, "a trailing NUL is not whitespace", raw=b"E:ID_SERIAL_SHORT=ABC\x00\n")
    add("nul_before_key_line_hides_key", M, None, ("I26",), raw=b"\x00E:ID_SERIAL_SHORT=HIDDEN\n")
    add("nul_in_unrelated_line_is_fine", U("OK-NUL-1"), None, ("I26",), raw=b"E:ID_MODEL=a\x00b\nE:ID_SERIAL_SHORT=OK-NUL-1\n")
    add("invalid_utf8_inside_value", M, None, raw=b"E:ID_SERIAL_SHORT=AB\xffCD\n")
    add("invalid_utf8_truncated_sequence", M, None, raw=b"E:ID_SERIAL_SHORT=AB\xc3\n")
    add("invalid_utf8_overlong", M, None, raw=b"E:ID_SERIAL_SHORT=\xc0\xaf\n")
    add("invalid_utf8_lone_continuation", M, None, raw=b"E:ID_SERIAL_SHORT=\x80\n")
    add("invalid_utf8_surrogate_encoding", M, None, raw=b"E:ID_SERIAL_SHORT=\xed\xa0\x80\n")
    add("invalid_utf8_in_other_line_is_fine", U("OK-UTF8-1"), "invalid bytes elsewhere must not discard the file", ("I26",),
        raw=b"E:ID_MODEL=caf\xe9\xff\nE:ID_SERIAL_SHORT=OK-UTF8-1\n")
    add("invalid_utf8_before_first_line_is_fine", U("OK-UTF8-2"), None, ("I26",), raw=b"\xff\xfe\nE:ID_SERIAL_SHORT=OK-UTF8-2\n")
    add("valid_utf8_non_ascii_in_other_line_is_fine", U("OK-UTF8-3"), None, ("I26",),
        text="S:disk/by-id/café\nE:ID_MODEL=café ☃\nE:ID_SERIAL_SHORT=OK-UTF8-3\n")
    add("non_ascii_serial_utf8", M, None, text="E:ID_SERIAL_SHORT=café\n")
    add("non_ascii_serial_emoji", M, None, text="E:ID_SERIAL_SHORT=disk\U0001f4be\n")
    add("non_ascii_fullwidth_letters", M, None, text="E:ID_SERIAL_SHORT=ＡＢＣ\n")
    add("nbsp_edges_not_trimmed", M, "U+00A0 is not ASCII whitespace", text="E:ID_SERIAL_SHORT= AB1 \n")
    add("ideographic_space_edges_not_trimmed", M, None, text="E:ID_SERIAL_SHORT=　AB1　\n")
    add("em_space_leading_not_trimmed", M, None, text="E:ID_SERIAL_SHORT= AB1\n")
    add("nel_edges_not_trimmed", M, None, text="E:ID_SERIAL_SHORT=\u0085AB1\n")
    add("bom_before_first_key_hides_it", M, "the first line then starts with U+FEFF, not E:", ("I26",),
        text="﻿E:ID_SERIAL_SHORT=BOM-HIDDEN\n")
    add("non_ascii_short_falls_to_scsi", U("SCSI-OK-9"), "unusable first candidate falls through", ("I7", "I12"),
        text="E:ID_SERIAL_SHORT=café\nE:ID_SCSI_SERIAL=SCSI-OK-9\n")
    add("nul_short_falls_to_scsi", U("SCSI-OK-8"), None, ("I7", "I12"), raw=b"E:ID_SERIAL_SHORT=A\x00B\nE:ID_SCSI_SERIAL=SCSI-OK-8\n")
    add("high_byte_only_value", M, None, raw=b"E:ID_SERIAL_SHORT=\xff\n")
    add("del_trailing_not_trimmed", M, None, raw=b"E:ID_SERIAL_SHORT=ABC\x7f\n")
    return out
