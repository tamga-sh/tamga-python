"""linux-tree manifests, part 2: NICs, DMI, machine-id and combined detect scenarios."""

from linux_cases import M, NS1, NS2, P, U, Tree, add_disk, add_part, mountinfo, put_udev


class Nics:
    """Adds interfaces the way sysfs lays them out: /sys/class/net/<n> is a symlink to the device
    tree, and <n>/device is a symlink to the parent bus device, whose `subsystem` link names the bus."""

    def __init__(self, tree):
        self.t = tree
        self.n = 0

    def add(self, name, address, assign="0", subsystem="pci", virtual=False, raw_address=None):
        t = self.t
        self.n += 1
        if virtual:
            dev_path = "sys/devices/virtual/net/" + name
        else:
            parent = {"usb": "sys/devices/pci0000:00/0000:00:14.0/usb1/1-%d/1-%d:1.0" % (self.n, self.n)}.get(
                subsystem, "sys/devices/pci0000:00/0000:00:%02x.0" % (self.n + 2))
            dev_path = parent + "/net/" + name
            t.link(dev_path + "/device", parent)
            if subsystem is not None:
                t.d("sys/bus/" + subsystem)
                t.link(parent + "/subsystem", "sys/bus/" + subsystem)
            else:
                t.d(parent)
        t.f(dev_path + "/address", raw_address if raw_address is not None else address + "\n")
        if assign is not None:
            t.f(dev_path + "/addr_assign_type", assign + "\n")
        t.f(dev_path + "/operstate", "up\n")
        t.link("sys/class/net/" + name, dev_path)
        return self


def nic_trees():
    out = []

    def tree(name, desc):
        t = Tree(name, desc)
        out.append(t)
        return t, Nics(t)

    t, n = tree("nics-addr-assign-type", "addr_assign_type 1 (random), 3 (set), 2 (stolen) are skipped; only 0 (permanent) counts.")
    n.add("eth0", "02:aa:00:00:00:01", "1").add("eth1", "02:aa:00:00:00:02", "3").add("eth2", "02:aa:00:00:00:03", "2")
    n.add("eth3", "52:54:00:12:34:56", "0")
    t.want("permanent-mac", U("52:54:00:12:34:56"))

    t, n = tree("nics-usb-excluded", "A USB NIC that sorts first is skipped; the PCI NIC is used.")
    n.add("enx001122334455", "00:11:22:33:44:55", "0", subsystem="usb").add("wlan0", "3c:97:0e:aa:bb:cc", "0")
    t.want("permanent-mac", U("3c:97:0e:aa:bb:cc"))

    t, n = tree("nics-virtual-excluded", "Bridge, veth, docker and tun have no device link even with addr_assign_type 0; lo is excluded.")
    n.add("br0", "02:42:ac:11:00:01", "0", virtual=True).add("docker0", "02:42:ac:11:00:02", "0", virtual=True)
    n.add("tun0", "02:42:ac:11:00:03", "0", virtual=True).add("veth1a2b3c", "02:42:ac:11:00:04", "0", virtual=True)
    n.add("eth0", "52:54:00:ab:cd:ef", "0")
    t.want("permanent-mac", U("52:54:00:ab:cd:ef"))

    t, n = tree("nics-only-virtual", "Container-like: only virtual interfaces and lo.")
    n.add("lo", "00:00:00:00:00:00", "0", virtual=True).add("eth0", "02:42:ac:11:00:02", "1", virtual=True)
    t.want("permanent-mac", M).det("default", ("err", [("boot-disk-serial", "missing"), ("permanent-mac", "missing")]))

    t, n = tree("nics-lo-excluded-by-name", "lo looks eligible in every respect (permanent, device link, PCI) but is excluded by name.")
    n.add("lo", "02:11:22:33:44:55", "0")
    t.want("permanent-mac", M)

    t, n = tree("nics-bytewise-eth10-before-eth2", "Names sort bytewise: eth10 < eth2 (a natural sort would pick eth2).")
    n.add("eth2", "02:00:00:00:00:02", "0").add("eth10", "02:00:00:00:00:0a", "0")
    t.want("permanent-mac", U("02:00:00:00:00:0a"))

    t, n = tree("nics-bytewise-uppercase-first", "Uppercase sorts before lowercase bytewise: Zeta0 < alpha0 (a case-insensitive sort would pick alpha0).")
    n.add("alpha0", "02:00:00:00:00:aa", "0").add("Zeta0", "02:00:00:00:00:bb", "0")
    t.want("permanent-mac", U("02:00:00:00:00:bb"))

    t, n = tree("nics-bytewise-eno-before-enp", "eno1 < enp0s3 ('o' < 'p').")
    n.add("enp0s3", "08:00:27:11:22:33", "0").add("eno1", "08:00:27:44:55:66", "0")
    t.want("permanent-mac", U("08:00:27:44:55:66"))

    t, n = tree("nics-ethernet-before-wifi", "enp3s0 < wlp2s0 bytewise although the Wi-Fi bus slot is lower.")
    n.add("wlp2s0", "3c:97:0e:00:00:01", "0").add("enp3s0", "3c:97:0e:00:00:02", "0")
    t.want("permanent-mac", U("3c:97:0e:00:00:02"))

    t, n = tree("nics-zero-and-broadcast-skipped", "All-zero and broadcast addresses (any case) are skipped; the next interface is used. Uppercase output is lowercased.")
    n.add("eth0", "00:00:00:00:00:00", "0").add("eth1", "FF:FF:FF:FF:FF:FF", "0").add("eth2", "ff:ff:ff:ff:ff:ff", "0")
    n.add("eth3", "AA:BB:CC:DD:EE:0F", "0")
    t.want("permanent-mac", U("aa:bb:cc:dd:ee:0f"))

    t, n = tree("nics-all-zero-only", "The only eligible interface has an all-zero address.")
    n.add("eth0", "00:00:00:00:00:00", "0")
    t.want("permanent-mac", M)

    t, n = tree("nics-virtio-subsystem", "A virtio NIC (subsystem virtio, not usb) is eligible.")
    n.add("eth0", "52:54:00:00:00:09", "0", subsystem="virtio")
    t.want("permanent-mac", U("52:54:00:00:00:09"))

    t, n = tree("nics-missing-addr-assign-type", "An interface without an addr_assign_type file is not proven permanent and is skipped.")
    n.add("eth0", "02:aa:aa:aa:aa:aa", None).add("eth1", "02:bb:bb:bb:bb:bb", "0")
    t.want("permanent-mac", U("02:bb:bb:bb:bb:bb")).mark("I18")

    t, n = tree("nics-missing-subsystem-link", "A device link whose target has no subsystem link is skipped.")
    n.add("eth0", "02:aa:aa:aa:aa:aa", "0", subsystem=None).add("eth1", "02:bb:bb:bb:bb:bb", "0")
    t.want("permanent-mac", U("02:bb:bb:bb:bb:bb")).mark("I18")

    t, n = tree("nics-malformed-address", "An interface whose address file is not a MAC is skipped.")
    n.add("eth0", "x", "0", raw_address="not-a-mac\n").add("eth1", "02:bb:bb:bb:bb:bb", "0")
    t.want("permanent-mac", U("02:bb:bb:bb:bb:bb")).mark("I18")

    t, n = tree("nics-address-without-newline-and-padded", "address file without newline / with surrounding whitespace.")
    n.add("eth0", "x", "0", raw_address="  02:12:34:56:78:9a  ")
    t.want("permanent-mac", U("02:12:34:56:78:9a"))

    t = Tree("nics-no-net-directory", "No /sys/class/net at all.")
    t.d("sys/class")
    t.want("permanent-mac", M)
    out.append(t)
    return out


def dmi_trees():
    out = []

    def tree(name, desc, **files):
        t = Tree(name, desc)
        for k, v in files.items():
            t.f("sys/class/dmi/id/" + k, v)
        if not files:
            t.d("sys/class/dmi/id")
        out.append(t)
        return t

    t = tree("dmi-readable", "Root can read DMI: UUID (uppercase, newline), system and board serials.",
             product_uuid="4C4C4544-0042-3510-8039-B7C04F594D32\n", product_serial="SYS-12345\n", board_serial="BRD-98765\n")
    t.want("smbios-system-uuid", U("4c4c4544-0042-3510-8039-b7c04f594d32")).want("smbios-serial", U("SYS-12345"))
    t.det("pinned-uuid", ("ok", "smbios-system-uuid"), sources=["smbios-system-uuid"],
          note="a root Linux service pins the SMBIOS UUID")
    t.det("pinned-serial", ("ok", "smbios-serial"), sources=["smbios-serial"])
    t.det("pinned-order-serial-then-uuid", ("ok", "smbios-serial"), sources=["smbios-serial", "smbios-system-uuid"], namespace=NS2)

    t = tree("dmi-placeholders", "UUID and both serials are placeholders.",
             product_uuid="03000200-0400-0500-0006-000700080009\n", product_serial="To Be Filled By O.E.M.\n",
             board_serial="Default string\n")
    t.want("smbios-system-uuid", P).want("smbios-serial", P)
    t.det("pinned-uuid-placeholder", ("err", [("smbios-system-uuid", "placeholder")]), sources=["smbios-system-uuid"])
    t.det("pinned-both-then-os", ("err", [("smbios-system-uuid", "placeholder"), ("smbios-serial", "placeholder"),
                                          ("os-machine-id", "missing")]),
          sources=["smbios-system-uuid", "smbios-serial", "os-machine-id"], allow=True)

    t = tree("dmi-uuid-all-ff", "UUID all ff.", product_uuid="ffffffff-ffff-ffff-ffff-ffffffffffff\n")
    t.want("smbios-system-uuid", P)
    t = tree("dmi-uuid-all-zero", "UUID all 00.", product_uuid="00000000-0000-0000-0000-000000000000\n")
    t.want("smbios-system-uuid", P)
    t = tree("dmi-uuid-other-placeholder-sequence", "The 00020003-... sequence.", product_uuid="00020003-0004-0005-0006-000700080009\n")
    t.want("smbios-system-uuid", P)
    t = tree("dmi-uuid-nearmiss-passes", "A UUID of repeated digits is not on the list (hyphens break the repeated-character rule).",
             product_uuid="11111111-1111-1111-1111-111111111111\n")
    t.want("smbios-system-uuid", U("11111111-1111-1111-1111-111111111111")).mark("I8")
    t = tree("dmi-uuid-malformed", "product_uuid holds something that is not a UUID.", product_uuid="not-a-uuid\n")
    t.want("smbios-system-uuid", M).mark("I10")

    t = tree("dmi-serial-falls-through-placeholder", "Placeholder system serial, valid board serial.",
             product_serial="System Serial Number\n", board_serial="B-REAL-1\n")
    t.want("smbios-serial", U("B-REAL-1")).mark("I12")
    t = tree("dmi-serial-board-only", "product_serial file absent, board_serial valid.", board_serial="  B-ONLY-1 \n")
    t.want("smbios-serial", U("B-ONLY-1"))
    t = tree("dmi-serial-product-wins", "Both valid: product_serial first.", product_serial="P-1\n", board_serial="B-1\n")
    t.want("smbios-serial", U("P-1"))
    t = tree("dmi-serial-mixed-reasons", "Empty system serial, placeholder board serial: the first existing candidate's reason.",
             product_serial="\n", board_serial="None\n")
    t.want("smbios-serial", M).mark("I12")
    t = tree("dmi-serial-control-char", "Control character inside the system serial; board serial valid.",
             product_serial="A\x01B\n", board_serial="B-2\n")
    t.want("smbios-serial", U("B-2")).mark("I12", "I7")
    t = tree("dmi-empty-directory", "DMI directory exists with no readable files.")
    t.want("smbios-system-uuid", M).want("smbios-serial", M)
    return out


def machine_id_trees():
    out = []

    def tree(name, desc, etc=None, dbus=None):
        t = Tree(name, desc)
        if etc is not None:
            t.f("etc/machine-id", etc)
        if dbus is not None:
            t.f("var/lib/dbus/machine-id", dbus)
        if etc is None and dbus is None:
            t.d("etc")
        out.append(t)
        return t

    t = tree("machine-id-etc-wins", "Both files, different values: /etc/machine-id wins; uppercase and newline normalised.",
             etc="6A1B2C3D4E5F60718293A4B5C6D7E8F9\n", dbus="ffeeddccbbaa99887766554433221100\n")
    t.want("os-machine-id", U("6a1b2c3d4e5f60718293a4b5c6d7e8f9"))
    t = tree("machine-id-dbus-fallback", "/etc/machine-id absent: /var/lib/dbus/machine-id.", dbus="0123456789abcdef0123456789abcdef\n")
    t.want("os-machine-id", U("0123456789abcdef0123456789abcdef"))
    t = tree("machine-id-none", "Container: neither file exists.")
    t.want("os-machine-id", M)
    t = tree("machine-id-etc-empty-dbus-valid", "Empty /etc/machine-id: falls through to the dbus copy.",
             etc="", dbus="0123456789abcdef0123456789abcdef\n")
    t.want("os-machine-id", U("0123456789abcdef0123456789abcdef")).mark("I12")
    t = tree("machine-id-etc-placeholder-dbus-valid", "All-zero /etc/machine-id: falls through to the dbus copy.",
             etc="00000000000000000000000000000000\n", dbus="0123456789abcdef0123456789abcdef\n")
    t.want("os-machine-id", U("0123456789abcdef0123456789abcdef")).mark("I12")
    t = tree("machine-id-all-zero", "All-zero id and no other file.", etc="00000000000000000000000000000000\n")
    t.want("os-machine-id", P)
    t = tree("machine-id-all-f-uppercase", "All F, uppercase.", etc="FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF\n")
    t.want("os-machine-id", P)
    t = tree("machine-id-empty-only", "Only an empty /etc/machine-id.", etc="\n")
    t.want("os-machine-id", M)
    t = tree("machine-id-padded", "Whitespace around the value.", etc="  \t0123456789ABCDEF0123456789abcdef \r\n")
    t.want("os-machine-id", U("0123456789abcdef0123456789abcdef"))
    t = tree("machine-id-control-char", "Control character inside the id.", etc="0123\x01456789abcdef\n")
    t.want("os-machine-id", M).mark("I7")
    return out


def combined_trees():
    out = []

    def base(name, desc, disk_serial="DISK-SERIAL-1", mac="52:54:00:12:34:56", machine_id="6a1b2c3d4e5f60718293a4b5c6d7e8f9\n"):
        t = Tree(name, desc)
        d = add_disk(t, "sda", "8:0")
        add_part(t, d, "sda1", "8:1", 1)
        t.f("proc/self/mountinfo", mountinfo("8:1"))
        lines = ["E:ID_MODEL=ACME"] + (["E:ID_SERIAL_SHORT=" + disk_serial] if disk_serial else [])
        put_udev(t, "8:0", *lines)
        if mac:
            Nics(t).add("eth0", mac, "0")
        if machine_id:
            t.f("etc/machine-id", machine_id)
        out.append(t)
        return t

    t = base("detect-all-sources-present", "Disk serial, MAC, machine-id and DMI all present: the default order picks the disk.")
    t.f("sys/class/dmi/id/product_uuid", "4c4c4544-0042-3510-8039-b7c04f594d32\n")
    t.want("boot-disk-serial", U("DISK-SERIAL-1")).want("permanent-mac", U("52:54:00:12:34:56"))
    t.want("os-machine-id", U("6a1b2c3d4e5f60718293a4b5c6d7e8f9")).want("smbios-system-uuid", U("4c4c4544-0042-3510-8039-b7c04f594d32"))
    t.det("default", ("ok", "boot-disk-serial"))
    t.det("default-allow-os-ids", ("ok", "boot-disk-serial"), allow=True)
    t.det("default-other-namespace", ("ok", "boot-disk-serial"), namespace=NS2)
    t.det("pinned-mac", ("ok", "permanent-mac"), sources=["permanent-mac"])
    t.det("pinned-mac-then-disk", ("ok", "permanent-mac"), sources=["permanent-mac", "boot-disk-serial"])
    t.det("pinned-disk-then-mac", ("ok", "boot-disk-serial"), sources=["boot-disk-serial", "permanent-mac"])
    t.det("pinned-machine-id-opted-in", ("ok", "os-machine-id"), sources=["os-machine-id"], allow=True)
    t.det("pinned-smbios-uuid", ("ok", "smbios-system-uuid"), sources=["smbios-system-uuid"])
    t.det("pinned-macos-source-on-linux", ("ok", "boot-disk-serial"), sources=["platform-uuid", "boot-disk-serial"],
          note="platform-uuid does not exist on Linux: not-on-this-platform, then the next source is tried")
    t.det("pinned-only-macos-source", ("err", [("platform-uuid", "not-on-this-platform")]), sources=["platform-uuid"])

    t = base("detect-vmware-user", "The documented staging situation: the virtual disk has no serial, so only the MAC remains.",
             disk_serial=None)
    t.want("boot-disk-serial", M).want("permanent-mac", U("52:54:00:12:34:56"))
    t.det("default", ("ok", "permanent-mac"))
    t.det("default-allow-os-ids", ("ok", "permanent-mac"), allow=True, note="os-machine-id is later in the order than the MAC")

    t = base("detect-machine-id-needs-opt-in", "Only the machine-id exists: refused unless the caller opts in; the error lists only the sources tried.",
             disk_serial=None, mac=None)
    t.want("os-machine-id", U("6a1b2c3d4e5f60718293a4b5c6d7e8f9"))
    t.det("default", ("err", [("boot-disk-serial", "missing"), ("permanent-mac", "missing")]))
    t.det("opted-in", ("ok", "os-machine-id"), allow=True)
    t.det("opted-in-other-namespace", ("ok", "os-machine-id"), allow=True, namespace=NS2)

    t = base("detect-nothing-usable", "Nothing at all: every source tried is listed with its reason.",
             disk_serial=None, mac=None, machine_id=None)
    t.det("default", ("err", [("boot-disk-serial", "missing"), ("permanent-mac", "missing")]))
    t.det("opted-in", ("err", [("boot-disk-serial", "missing"), ("permanent-mac", "missing"), ("os-machine-id", "missing")]), allow=True)

    t = base("detect-placeholder-moves-on", "A placeholder disk serial counts as unusable and detection moves to the MAC.",
             disk_serial="None")
    t.want("boot-disk-serial", P)
    t.det("default", ("ok", "permanent-mac"))
    t.det("pinned-disk-only", ("err", [("boot-disk-serial", "placeholder")]), sources=["boot-disk-serial"])

    t = base("detect-placeholder-machine-id", "Opted in, but the machine-id is a placeholder.", disk_serial=None, mac=None,
             machine_id="00000000000000000000000000000000\n")
    t.det("opted-in", ("err", [("boot-disk-serial", "missing"), ("permanent-mac", "missing"), ("os-machine-id", "placeholder")]), allow=True)
    return out


def all_trees():
    return nic_trees() + dmi_trees() + machine_id_trees() + combined_trees()
