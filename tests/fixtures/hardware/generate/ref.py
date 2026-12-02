"""Reference model for the tamga-hw-v1 vectors.

Standard library only. Contains NO SDK code and imports none. It is the independent
implementation the vectors are derived from and checked against; see ../README.md.

Every function returns either ("value", <str>) or ("reason", <contract reason>) where a
result is needed, so a case can be compared with its hand-written expectation.
"""

import hashlib
import os
import re

SCHEME = "tamga-hw-v1"
V1_DOMAIN = "tamga-fingerprint-v1"
US = "\x1f"

REASONS = ("not-on-this-platform", "permission-denied", "missing", "placeholder", "io-error")
SOURCES = {
    "smbios-system-uuid": "hardware",
    "smbios-serial": "hardware",
    "platform-uuid": "hardware",
    "boot-disk-serial": "hardware",
    "permanent-mac": "hardware-weak",
    "os-machine-id": "os-install",
}
STRENGTHS = ("hardware", "hardware-weak", "os-install")

WS = " \t\r\n\x0b\x0c"
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
UUID_ANY_CASE_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
MAC_RE = re.compile(r"[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}")
MAJMIN_RE = re.compile(r"[0-9]+:[0-9]+")

PLACEHOLDER_UUIDS = (
    "00000000-0000-0000-0000-000000000000",
    "ffffffff-ffff-ffff-ffff-ffffffffffff",
    "03000200-0400-0500-0006-000700080009",
    "00020003-0004-0005-0006-000700080009",
)
PLACEHOLDER_STRINGS = (
    "none",
    "not specified",
    "not settable",
    "not applicable",
    "n/a",
    "default string",
    "to be filled by o.e.m.",
    "system serial number",
    "chassis serial number",
    "base board serial number",
    "0",
    "123456789",
    "0123456789",
)


class InvalidNamespace(ValueError):
    pass


class InvalidOptions(ValueError):
    pass


class ComputeError(ValueError):
    pass


def value(v):
    return ("value", v)


def reason(r):
    assert r in REASONS, r
    return ("reason", r)


MISSING = reason("missing")


def to_json(res):
    return {res[0]: res[1]}


# --------------------------------------------------------------------------- v1 compute

def compute_canonical(components):
    """The existing v1 rule, re-derived from fingerprint.json's _spec (see selfcheck)."""
    if not components:
        raise ComputeError("at least one component is required")
    seen = set()
    parts = []
    for label, val in components:
        if label == "":
            raise ComputeError("empty label")
        if any(not (0x21 <= ord(c) <= 0x7E) or c == "=" for c in label):
            raise ComputeError("bad label")
        if label in seen:
            raise ComputeError("duplicate label")
        seen.add(label)
        trimmed = val.strip(WS)
        if any(ord(c) < 0x20 or ord(c) == 0x7F for c in trimmed):
            raise ComputeError("control character in value")
        parts.append(label + "=" + trimmed)
    parts.sort(key=lambda s: s.encode("utf-8"))
    return V1_DOMAIN + US + US.join(parts)


def compute(components):
    return hashlib.sha256(compute_canonical(components).encode("utf-8")).hexdigest()


def selfcheck_compute(fixture_path):
    """Reproduce every vector and every rejection of the existing v1 fixture."""
    import json

    with open(fixture_path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    checked = 0
    for v in data["vectors"]:
        canonical = compute_canonical([tuple(c) for c in v["components"]])
        shown = canonical.replace(US, "<US>")
        if shown != v["canonical"]:
            raise AssertionError("canonical mismatch for %s: %r != %r" % (v["name"], shown, v["canonical"]))
        got = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        if got != v["fingerprint"]:
            raise AssertionError("hash mismatch for %s" % v["name"])
        checked += 1
    rejected = 0
    for r in data["rejected"]:
        try:
            compute_canonical([tuple(c) for c in r["components"]])
        except ComputeError:
            rejected += 1
            continue
        raise AssertionError("rejection not reproduced: %s" % r["name"])
    return checked, rejected


def check_namespace(ns):
    if not isinstance(ns, str) or UUID_RE.fullmatch(ns) is None:
        raise InvalidNamespace(ns)


def hw_components(ns, source, val):
    check_namespace(ns)
    assert source in SOURCES, source
    return [("scheme", SCHEME), ("ns", ns), ("source", source), ("value", val)]


def hw_canonical(ns, source, val):
    return compute_canonical(hw_components(ns, source, val)).replace(US, "<US>")


def hw_fingerprint(ns, source, val):
    return compute(hw_components(ns, source, val))


# --------------------------------------------------------------------------- placeholders

def ascii_lower(s):
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in s)


def is_placeholder(v):
    """v is already normalised (trimmed). Whole-value, ASCII case-insensitive comparison."""
    low = ascii_lower(v)
    if low in PLACEHOLDER_UUIDS or low in PLACEHOLDER_STRINGS:
        return True
    return len(v) >= 1 and all(c == v[0] for c in v)


def usable(res):
    """Placeholder gate applied after normalisation."""
    if res[0] == "value" and is_placeholder(res[1]):
        return reason("placeholder")
    return res


# --------------------------------------------------------------------------- normalisers

def _bad_char(c):
    """Any character outside printable ASCII 0x20-0x7E. Text read from a file is decoded as latin-1,
    so a byte and a character are the same thing here."""
    return not (0x20 <= ord(c) <= 0x7E)


def norm_serial(raw):
    t = raw.strip(WS)
    if t == "" or any(_bad_char(c) for c in t):
        return MISSING
    return value(t)


def norm_machine_id(raw):
    res = norm_serial(raw)
    return value(ascii_lower(res[1])) if res[0] == "value" else res


def norm_uuid_text(raw):
    t = raw.strip(WS)
    if UUID_ANY_CASE_RE.fullmatch(t) is None:
        return MISSING
    return value(ascii_lower(t))


def uuid_swaps(version):
    return tuple(version) >= (2, 6)


def norm_uuid_bytes(b, version):
    if len(b) != 16:
        return MISSING
    b = bytes(b)
    if uuid_swaps(version):
        b = b[0:4][::-1] + b[4:6][::-1] + b[6:8][::-1] + b[8:]
    h = b.hex()
    return value("%s-%s-%s-%s-%s" % (h[0:8], h[8:12], h[12:16], h[16:20], h[20:32]))


def norm_mac_text(raw):
    t = raw.strip(WS)
    if MAC_RE.fullmatch(t) is None:
        return MISSING
    return value(ascii_lower(t))


def norm_mac_bytes(b):
    if len(b) != 6:
        return MISSING
    h = bytes(b).hex()
    return value(":".join(h[i:i + 2] for i in range(0, 12, 2)))


MAC_EXCLUDED = ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff")


# --------------------------------------------------------------------------- ordered fallback (rule R)

def ordered(candidates):
    """Candidates are None (does not exist) or an already usable()-gated result."""
    first = None
    for c in candidates:
        if c is None:
            continue
        if c[0] == "value":
            return c
        if first is None:
            first = c
    return first if first is not None else MISSING


# --------------------------------------------------------------------------- SMBIOS

def _string_at(strings, idx):
    if idx == 0 or idx > len(strings):
        return None
    return strings[idx - 1].decode("latin-1")


def _serial_field(fmt, strings):
    if len(fmt) < 8:
        return MISSING
    s = _string_at(strings, fmt[7])
    if s is None:
        return MISSING
    return usable(norm_serial(s))


def smbios_extract(version, table):
    out = {"system_uuid": MISSING, "system_serial": MISSING, "board_serial": MISSING}
    n = len(table)
    p = 0
    seen1 = seen2 = False
    while p + 4 <= n:
        typ, length = table[p], table[p + 1]
        if length < 4 or p + length > n:
            break
        j = table.find(b"\x00\x00", p + length)
        if j < 0:
            break
        if typ == 127:
            break
        strings = table[p + length:j].split(b"\x00") if j > p + length else []
        fmt = table[p:p + length]
        if typ == 1 and not seen1:
            seen1 = True
            if length >= 0x18:
                out["system_uuid"] = usable(norm_uuid_bytes(fmt[8:24], version))
            out["system_serial"] = _serial_field(fmt, strings)
        elif typ == 2 and not seen2:
            seen2 = True
            out["board_serial"] = _serial_field(fmt, strings)
        p = j + 2
    return out


RAW_HEADER = 8


def u32(b):
    return int.from_bytes(b, "little")


def smbios_raw_extract(raw):
    """RawSMBIOSData: Used20CallingMethod, Major, Minor, DmiRevision, Length (u32 LE), then the table.
    The table is bounded by Length (clamped to the bytes actually present)."""
    if len(raw) < RAW_HEADER:
        return {"system_uuid": MISSING, "system_serial": MISSING, "board_serial": MISSING}
    version = (raw[1], raw[2])
    length = u32(raw[4:8])
    table = raw[RAW_HEADER:RAW_HEADER + min(length, len(raw) - RAW_HEADER)]
    return smbios_extract(version, table)


# --------------------------------------------------------------------------- Windows buffers

SDD_HEADER = 36


def parse_storage_descriptor(buf):
    """STORAGE_DEVICE_DESCRIPTOR: SerialNumberOffset is the u32 at byte 24."""
    if len(buf) < SDD_HEADER:
        return MISSING
    off = u32(buf[24:28])
    if off == 0 or off < SDD_HEADER or off >= len(buf):
        return MISSING
    end = buf.find(b"\x00", off)
    if end < 0:
        return MISSING
    return usable(norm_serial(buf[off:end].decode("latin-1")))


def parse_disk_extents(buf):
    """VOLUME_DISK_EXTENTS: u32 count, 4 bytes padding, then 24-byte DISK_EXTENTs (DiskNumber first).
    Returns ("disk", lowest unsigned DiskNumber) or MISSING."""
    if len(buf) < 8:
        return MISSING
    n = u32(buf[0:4])
    if n == 0 or 8 + 24 * n > len(buf):
        return MISSING
    return ("disk", min(u32(buf[8 + 24 * i:12 + 24 * i]) for i in range(n)))


ADAPTER_TYPES = (6, 71)


def select_adapter(adapters):
    cands = []
    for a in adapters:
        if a["if_type"] not in ADAPTER_TYPES:
            continue
        addr = bytes.fromhex(a["physical_address_hex"])
        if len(addr) != 6:
            continue
        mac = norm_mac_bytes(addr)
        if mac[1] in MAC_EXCLUDED:
            continue
        cands.append((a["adapter_name"].encode("ascii"), mac))
    if not cands:
        return MISSING
    cands.sort(key=lambda c: c[0])
    return cands[0][1]


# --------------------------------------------------------------------------- udev

def udev_value(text, key):
    """text is latin-1 decoded bytes; lines end at LF only (CR, VT, FF, NEL, U+2028 are not line ends)."""
    prefix = "E:" + key + "="
    for line in text.split("\n"):
        if line.startswith(prefix):
            return line[len(prefix):]
    return None


def _gate(raw, norm=norm_serial):
    return None if raw is None else usable(norm(raw))


def udev_serial_candidates(text):
    return [_gate(udev_value(text, k)) for k in ("ID_SERIAL_SHORT", "ID_SCSI_SERIAL")]


def udev_serial(text):
    return ordered(udev_serial_candidates(text))


def latin1(b):
    return b.decode("latin-1")


def udev_serial_from_case(case):
    """Cases carry either `text` (a JSON string, taken as its UTF-8 bytes) or `text_hex` (raw bytes)."""
    if "text_hex" in case:
        return udev_serial(latin1(bytes.fromhex(case["text_hex"])))
    return udev_serial(latin1(case["text"].encode("utf-8")))


# --------------------------------------------------------------------------- Linux readers (real files under a root)

def read_text(path):
    """File content as latin-1 text (one character per byte); ENOENT maps to None."""
    try:
        with open(path, "rb") as fh:
            return latin1(fh.read())
    except FileNotFoundError:
        return None
    except IsADirectoryError:
        return None


def mountinfo_root_majmin(text):
    found = None
    for line in text.split("\n"):
        f = line.split(" ")
        if len(f) >= 5 and f[4] == "/":
            found = f[2]
    return found


MAX_STEPS = 32


def physical_disk_dir(root, majmin):
    """Returns ("disk", dir) or a reason result. Each partition-to-parent or dm/md-to-slave hop is one
    step; more than MAX_STEPS steps is io-error (a loop or an absurd stack)."""
    start = os.path.join(root, "sys/dev/block", majmin)
    if not os.path.exists(start):
        return MISSING
    d = os.path.realpath(start)
    steps = 0
    while True:
        if os.path.exists(os.path.join(d, "partition")):
            d = os.path.dirname(d)
        elif os.path.isdir(os.path.join(d, "dm")) or os.path.isdir(os.path.join(d, "md")):
            slaves = os.path.join(d, "slaves")
            if not os.path.isdir(slaves):
                return MISSING
            names = sorted(os.listdir(slaves), key=lambda s: s.encode("utf-8"))
            if not names:
                return MISSING
            d = os.path.realpath(os.path.join(slaves, names[0]))
        else:
            return ("disk", d)
        steps += 1
        if steps > MAX_STEPS:
            return reason("io-error")


def read_boot_disk_serial(root):
    mi = read_text(os.path.join(root, "proc/self/mountinfo"))
    if mi is None:
        return MISSING
    majmin = mountinfo_root_majmin(mi)
    if majmin is None or MAJMIN_RE.fullmatch(majmin) is None:
        return MISSING
    found = physical_disk_dir(root, majmin)
    if found[0] != "disk":
        return found
    disk = found[1]
    devnum = read_text(os.path.join(disk, "dev"))
    if devnum is None or MAJMIN_RE.fullmatch(devnum.strip(WS)) is None:
        return MISSING
    cands = []
    udev = read_text(os.path.join(root, "run/udev/data", "b" + devnum.strip(WS)))
    if udev is not None:
        cands.extend(udev_serial_candidates(udev))
    m = re.fullmatch(r"(nvme[0-9]+)n[0-9]+", os.path.basename(disk))
    if m:
        cands.append(_gate(read_text(os.path.join(root, "sys/class/nvme", m.group(1), "serial"))))
    return ordered(cands)


def read_permanent_mac(root):
    base = os.path.join(root, "sys/class/net")
    if not os.path.isdir(base):
        return MISSING
    for name in sorted(os.listdir(base), key=lambda s: s.encode("utf-8")):
        if name == "lo":
            continue
        d = os.path.join(base, name)
        assign = read_text(os.path.join(d, "addr_assign_type"))
        if assign is None or assign.strip(WS) != "0":
            continue
        dev = os.path.join(d, "device")
        if not os.path.islink(dev):
            continue
        sub = os.path.join(dev, "subsystem")
        if not os.path.islink(sub):
            continue
        if os.path.basename(os.readlink(sub)) == "usb":
            continue
        addr = read_text(os.path.join(d, "address"))
        if addr is None:
            continue
        mac = norm_mac_text(addr)
        if mac[0] != "value" or mac[1] in MAC_EXCLUDED:
            continue
        return mac
    return MISSING


def read_smbios_system_uuid(root):
    t = read_text(os.path.join(root, "sys/class/dmi/id/product_uuid"))
    if t is None:
        return MISSING
    return usable(norm_uuid_text(t))


def read_smbios_serial(root):
    base = os.path.join(root, "sys/class/dmi/id")
    return ordered([_gate(read_text(os.path.join(base, n))) for n in ("product_serial", "board_serial")])


def read_os_machine_id(root):
    cands = [
        _gate(read_text(os.path.join(root, p)), norm_machine_id)
        for p in ("etc/machine-id", "var/lib/dbus/machine-id")
    ]
    return ordered(cands)


def read_platform_uuid(root):
    return reason("not-on-this-platform")


READERS = {
    "boot-disk-serial": read_boot_disk_serial,
    "permanent-mac": read_permanent_mac,
    "smbios-system-uuid": read_smbios_system_uuid,
    "smbios-serial": read_smbios_serial,
    "os-machine-id": read_os_machine_id,
    "platform-uuid": read_platform_uuid,
}

PLATFORM_SOURCES = {
    "windows": ("smbios-system-uuid", "smbios-serial", "boot-disk-serial", "permanent-mac", "os-machine-id"),
    "macos": ("platform-uuid", "smbios-serial"),
    "linux": ("boot-disk-serial", "permanent-mac", "smbios-system-uuid", "smbios-serial", "os-machine-id"),
    "ios": ("os-machine-id",),
    "android": ("os-machine-id",),
    "other": (),
}
DEFAULT_ORDER = {
    "windows": ("smbios-system-uuid", "smbios-serial", "boot-disk-serial", "permanent-mac", "os-machine-id"),
    "macos": ("platform-uuid", "smbios-serial", "os-machine-id"),
    "linux": ("boot-disk-serial", "permanent-mac", "os-machine-id"),
    "ios": ("os-machine-id",),
    "android": ("os-machine-id",),
    "other": (),
}
WINDOWS_SERIAL_KEYS = ("smbios-system-serial", "smbios-board-serial")


def check_pins(sources, allow):
    if sources is None:
        return
    if len(sources) == 0 or len(set(sources)) != len(sources) or any(s not in SOURCES for s in sources):
        raise InvalidOptions("pin")
    if "os-machine-id" in sources and not allow:
        raise InvalidOptions("os-machine-id pinned without opt-in")


def detect(platform, read, ns, sources=None, allow_os_install_ids=False):
    """read(key) returns a finished (normalised, placeholder-gated) result. The namespace and the pin are
    validated, in that order, before the first read."""
    check_namespace(ns)
    check_pins(sources, allow_os_install_ids)
    if sources is None:
        order = [s for s in DEFAULT_ORDER[platform] if s != "os-machine-id" or allow_os_install_ids]
    else:
        order = list(sources)
    if not order:
        return {"ok": False, "reasons": [], "reason": "not-on-this-platform"}
    tried = []
    for src in order:
        if src not in PLATFORM_SOURCES[platform]:
            res = reason("not-on-this-platform")
        elif platform == "windows" and src == "smbios-serial":
            first = None
            res = None
            for key in WINDOWS_SERIAL_KEYS:
                r = read(key)
                if r[0] == "value":
                    res = r
                    break
                first = first or r
            res = res or first
        else:
            res = read(src)
        if res[0] == "value":
            return {"ok": True, "fingerprint": hw_fingerprint(ns, src, res[1]), "source": src,
                    "strength": SOURCES[src]}
        tried.append({"source": src, "reason": res[1]})
    return {"ok": False, "reasons": tried}


def linux_detect(root, ns, sources=None, allow_os_install_ids=False):
    return detect("linux", lambda key: READERS[key](root), ns, sources, allow_os_install_ids)


# --------------------------------------------------------------------------- metadata

def activation_metadata(kind, source, strength, caller):
    """Returns ("metadata", dict) or ("error", "reserved-key")."""
    if caller is not None and "fingerprint" in caller:
        return ("error", "reserved-key")
    out = dict(caller) if caller is not None else {}
    if kind == "detected":
        assert SOURCES[source] == strength
        out["fingerprint"] = {"scheme": SCHEME, "source": source, "strength": strength}
    else:
        out["fingerprint"] = {"scheme": "custom"}
    return ("metadata", out)


# --------------------------------------------------------------------------- tree materialisation

def safe_rel_path(p):
    if not p or p.startswith("/") or "\\" in p or "\x00" in p:
        return False
    parts = p.split("/")
    return all(seg not in ("", ".", "..") for seg in parts)


def materialise(manifest, root):
    """Create dirs, then files, then symlinks, exactly as the README of the vectors describes."""
    for d in manifest.get("dirs", []):
        assert safe_rel_path(d), d
        os.makedirs(os.path.join(root, d), exist_ok=True)
    for path, text in manifest["files"].items():
        assert safe_rel_path(path), path
        full = os.path.join(root, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "wb") as fh:
            fh.write(text.encode("utf-8"))
    for path, hx in manifest.get("files_hex", {}).items():
        assert safe_rel_path(path), path
        full = os.path.join(root, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "wb") as fh:
            fh.write(bytes.fromhex(hx))
    for path, target in manifest["symlinks"].items():
        assert safe_rel_path(path), path
        assert not target.startswith("/"), target
        full = os.path.join(root, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        os.symlink(target, full)
