#!/usr/bin/env python3
"""Schema and consistency check for the tamga-hw-v1 vectors. Standard library only.

Usage:  python3 validate.py [VECTORS_DIR] [--fixture PATH]

Checks every JSON file for required fields, value shapes and contract enums, then recomputes every
expectation with the reference model (ref.py) and compares. Exit status 1 on any problem.
"""

import json
import os
import re
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import ref  # noqa: E402

SPECS = {
    "smbios.json": "Each case runs the SMBIOS structure walk on table_hex (no RawSMBIOSData header) with the header's "
                   "version and compares system_uuid, system_serial and board_serial. Each expect field is "
                   "{value} or {reason}. See README.md.",
    "linux-udev.json": "text (a JSON string, taken as its UTF-8 bytes) or text_hex (raw bytes) is the whole content of "
                       "/run/udev/data/b<maj>:<min>; expect is the serial or the reason. See README.md.",
    "smbios-raw.json": "Like smbios.json, but raw_hex is the whole RawSMBIOSData buffer: 8-byte header (Used20CallingMethod, "
                       "Major, Minor, DmiRevision, Length u32 LE) then the table, bounded by Length. See README.md.",
    "detector.json": "Detector over mocked readers per platform: pins, opt-in, source order, serial chain, validation before "
                     "any read. See README.md.",
    "windows-buffers.json": "storage_descriptors, disk_extents and adapters: parsers over the Windows API buffers. See README.md.",
    "placeholders.json": "is_placeholder(value) on an already-normalised value must equal expect. lists is the canonical list. See README.md.",
    "normalise.json": "Each case normalises input for its kind and expects {value} or {reason}. See README.md.",
    "hardware-fingerprint.json": "vectors: hash (namespace, source, value) and compare canonical and fingerprint. "
                                 "invalid_namespaces: must fail with invalid-namespace. See README.md.",
    "metadata.json": "Build the activation metadata from input and caller_metadata. expect is {metadata} or {error}. See README.md.",
}

UUID_RE = ref.UUID_RE
HEX64 = re.compile(r"[0-9a-f]{64}")
HEX = re.compile(r"(?:[0-9a-f]{2})*")
INTERP_RE = re.compile(r"I[0-9]+")
NAME_RE = re.compile(r"[A-Za-z0-9_.:+-]+")
KINDS = ("uuid-bytes", "uuid-text", "serial", "mac-text", "mac-bytes", "machine-id", "serial-bytes", "machine-id-bytes")
BYTE_KINDS = ("serial-bytes", "machine-id-bytes")
HEX_KINDS = ("uuid-bytes", "mac-bytes") + BYTE_KINDS


class Problems(list):
    def add(self, where, msg):
        self.append("%s: %s" % (where, msg))


def load(path):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def walk_strings(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield k
            yield from walk_strings(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from walk_strings(v)


def check_res_obj(p, where, obj, allowed_reasons=ref.REASONS):
    if not isinstance(obj, dict) or len(obj) != 1 or next(iter(obj)) not in ("value", "reason"):
        p.add(where, "expect must be exactly one of {value} or {reason}: %r" % (obj,))
        return None
    k, v = next(iter(obj.items()))
    if not isinstance(v, str):
        p.add(where, "value/reason must be a string")
        return None
    if k == "reason" and v not in allowed_reasons:
        p.add(where, "reason %r is not allowed here" % v)
        return None
    return (k, v)


def check_names(p, f, cases):
    seen = {}
    for c in cases:
        name = c.get("name")
        if not isinstance(name, str) or not NAME_RE.fullmatch(name):
            p.add(f, "bad name %r" % (name,))
            continue
        if name.lower() in seen:
            p.add(f, "duplicate (case-insensitive) name %r" % name)
        seen[name.lower()] = True
        for i in c.get("interpretation", []):
            if not INTERP_RE.fullmatch(i):
                p.add("%s/%s" % (f, name), "bad interpretation id %r" % i)


def check_no_nul(p, f, data):
    for s in walk_strings(data):
        if "\x00" in s:
            p.add(f, "a string contains U+0000: %r" % s[:40])
            return


def check_smbios(p, data):
    f = "smbios.json"
    cases = data["cases"]
    check_names(p, f, cases)
    for c in cases:
        w = "%s/%s" % (f, c.get("name"))
        ver = c.get("version")
        if not (isinstance(ver, list) and len(ver) == 2 and all(isinstance(x, int) and 0 <= x <= 255 for x in ver)):
            p.add(w, "version must be [major, minor] bytes")
            continue
        if not isinstance(c.get("table_hex"), str) or not HEX.fullmatch(c["table_hex"]):
            p.add(w, "table_hex must be lowercase hex with an even length")
            continue
        exp = c.get("expect", {})
        if set(exp) != {"system_uuid", "system_serial", "board_serial"}:
            p.add(w, "expect must have exactly system_uuid, system_serial, board_serial")
            continue
        got = ref.smbios_extract(tuple(ver), bytes.fromhex(c["table_hex"]))
        for k in exp:
            r = check_res_obj(p, w + "/" + k, exp[k], ("missing", "placeholder"))
            if r is None:
                continue
            if k == "system_uuid" and r[0] == "value" and not UUID_RE.fullmatch(r[1]):
                p.add(w, "system_uuid is not lowercase 8-4-4-4-12")
            if r != got[k]:
                p.add(w, "%s: file says %r, reference says %r" % (k, r, got[k]))


def check_udev(p, data):
    f = "linux-udev.json"
    check_names(p, f, data["cases"])
    for c in data["cases"]:
        w = "%s/%s" % (f, c.get("name"))
        if ("text" in c) == ("text_hex" in c):
            p.add(w, "exactly one of text and text_hex is required")
            continue
        if "text_hex" in c and not HEX.fullmatch(c["text_hex"]):
            p.add(w, "text_hex must be lowercase hex")
            continue
        r = check_res_obj(p, w, c.get("expect"), ("missing", "placeholder"))
        got = ref.udev_serial_from_case(c)
        if r is not None and r != got:
            p.add(w, "file says %r, reference says %r" % (r, got))


def check_placeholders(p, data):
    f = "placeholders.json"
    if data["lists"] != {"uuids": list(ref.PLACEHOLDER_UUIDS), "strings": list(ref.PLACEHOLDER_STRINGS)}:
        p.add(f, "lists differ from the contract lists in ref.py")
    check_names(p, f, data["cases"])
    for c in data["cases"]:
        w = "%s/%s" % (f, c.get("name"))
        if c.get("kind") not in ("uuid", "string") or c.get("expect") not in ("placeholder", "ok"):
            p.add(w, "bad kind or expect")
            continue
        v = c["value"]
        if v != v.strip(ref.WS) or v == "":
            p.add(w, "value must be non-empty and already trimmed")
        if (c["expect"] == "placeholder") != ref.is_placeholder(v):
            p.add(w, "reference disagrees for %r" % v)
        if c["kind"] == "uuid" and not (len(v) == 36 or c["expect"] == "ok"):
            p.add(w, "uuid placeholder must be 36 characters")


def check_normalise(p, data):
    f = "normalise.json"
    check_names(p, f, data["cases"])
    for c in data["cases"]:
        w = "%s/%s" % (f, c.get("name"))
        kind = c.get("kind")
        if kind not in KINDS:
            p.add(w, "bad kind %r" % (kind,))
            continue
        if (kind == "uuid-bytes") != ("version" in c):
            p.add(w, "version is required for uuid-bytes and only there")
        field = "input_hex" if kind in BYTE_KINDS else "input"
        other = "input" if field == "input_hex" else "input_hex"
        if not isinstance(c.get(field), str) or other in c:
            p.add(w, "%s requires a string %s and no %s" % (kind, field, other))
            continue
        r = check_res_obj(p, w, c.get("expect"), ("missing",))
        if kind in HEX_KINDS:
            if not HEX.fullmatch(c[field]):
                p.add(w, "%s must be lowercase hex" % field)
                continue
            raw = bytes.fromhex(c[field])
        elif any(ord(ch) >= 0x80 for ch in c["input"]) and (r is None or r[0] != "reason"):
            p.add(w, "a non-ASCII text input must expect missing")
        if kind == "uuid-bytes":
            got = ref.norm_uuid_bytes(raw, tuple(c["version"]))
        elif kind == "mac-bytes":
            got = ref.norm_mac_bytes(raw)
        elif kind == "serial-bytes":
            got = ref.norm_serial(ref.latin1(raw))
        elif kind == "machine-id-bytes":
            got = ref.norm_machine_id(ref.latin1(raw))
        else:
            text = c["input"]
            got = {"uuid-text": ref.norm_uuid_text, "serial": ref.norm_serial, "mac-text": ref.norm_mac_text,
                   "machine-id": ref.norm_machine_id}[kind](text)
        if r is not None and r != got:
            p.add(w, "file says %r, reference says %r" % (r, got))


def check_smbios_raw(p, data):
    f = "smbios-raw.json"
    check_names(p, f, data["cases"])
    for c in data["cases"]:
        w = "%s/%s" % (f, c.get("name"))
        if not isinstance(c.get("raw_hex"), str) or not HEX.fullmatch(c["raw_hex"]):
            p.add(w, "raw_hex must be lowercase hex with an even length")
            continue
        exp = c.get("expect", {})
        if set(exp) != {"system_uuid", "system_serial", "board_serial"}:
            p.add(w, "expect must have exactly system_uuid, system_serial, board_serial")
            continue
        got = ref.smbios_raw_extract(bytes.fromhex(c["raw_hex"]))
        for k in exp:
            r = check_res_obj(p, w + "/" + k, exp[k], ("missing", "placeholder"))
            if r is not None and r != got[k]:
                p.add(w, "%s: file says %r, reference says %r" % (k, r, got[k]))


def check_windows(p, data):
    f = "windows-buffers.json"
    for sec in ("storage_descriptors", "disk_extents", "adapters"):
        check_names(p, f + "/" + sec, data[sec])
    for c in data["storage_descriptors"]:
        w = "%s/storage_descriptors/%s" % (f, c.get("name"))
        if not isinstance(c.get("buffer_hex"), str) or not HEX.fullmatch(c["buffer_hex"]):
            p.add(w, "buffer_hex must be lowercase hex")
            continue
        r = check_res_obj(p, w, c.get("expect"), ("missing", "placeholder"))
        got = ref.parse_storage_descriptor(bytes.fromhex(c["buffer_hex"]))
        if r is not None and r != got:
            p.add(w, "file says %r, reference says %r" % (r, got))
    for c in data["disk_extents"]:
        w = "%s/disk_extents/%s" % (f, c.get("name"))
        if not isinstance(c.get("buffer_hex"), str) or not HEX.fullmatch(c["buffer_hex"]):
            p.add(w, "buffer_hex must be lowercase hex")
            continue
        got = ref.parse_disk_extents(bytes.fromhex(c["buffer_hex"]))
        want = {"disk_number": got[1]} if got[0] == "disk" else {"reason": got[1]}
        if c.get("expect") != want:
            p.add(w, "file says %r, reference says %r" % (c.get("expect"), want))
    for c in data["adapters"]:
        w = "%s/adapters/%s" % (f, c.get("name"))
        ok = True
        for a in c.get("adapters", []):
            if set(a) != {"adapter_name", "if_type", "if_index", "physical_address_hex"} or not HEX.fullmatch(a["physical_address_hex"]):
                p.add(w, "bad adapter record %r" % (a,))
                ok = False
        if not ok:
            continue
        r = check_res_obj(p, w, c.get("expect"), ("missing",))
        got = ref.select_adapter(c["adapters"])
        if r is not None and r != got:
            p.add(w, "file says %r, reference says %r" % (r, got))


def check_detector(p, data):
    f = "detector.json"
    check_names(p, f, data["cases"])
    for c in data["cases"]:
        w = "%s/%s" % (f, c.get("name"))
        plat = c.get("platform")
        if plat not in ref.PLATFORM_SOURCES:
            p.add(w, "bad platform %r" % (plat,))
            continue
        allowed = set(ref.PLATFORM_SOURCES[plat])
        if plat == "windows":
            allowed = (allowed - {"smbios-serial"}) | set(ref.WINDOWS_SERIAL_KEYS)
        readers = {}
        for k, v in c.get("readers", {}).items():
            if k not in allowed:
                p.add(w, "reader key %r is not a reader of %s" % (k, plat))
            r = check_res_obj(p, "%s/readers/%s" % (w, k), v)
            if r is not None:
                readers[k] = r
        log = []

        def read(key, readers=readers, log=log):
            log.append(key)
            return readers[key]

        try:
            res = ref.detect(plat, read, c["namespace"], c["sources"], c["allow_os_install_ids"])
        except ref.InvalidNamespace:
            want = {"error": "invalid-namespace", "reads": 0}
            res = None
            if log:
                p.add(w, "a reader was called before validation")
        except ref.InvalidOptions:
            want = {"error": "invalid-options", "reads": 0}
            res = None
            if log:
                p.add(w, "a reader was called before validation")
        except KeyError as exc:
            p.add(w, "the case reads %s but lists no such reader" % exc)
            continue
        if res is not None:
            if res["ok"]:
                want = {"fingerprint": res["fingerprint"], "source": res["source"], "strength": res["strength"]}
            else:
                want = {"error": "no-usable-source", "reasons": res["reasons"]}
                if "reason" in res:
                    want["reason"] = res["reason"]
                for rr in res["reasons"]:
                    if rr["reason"] not in ref.REASONS:
                        p.add(w, "bad reason")
        if c.get("expect") != want:
            p.add(w, "file says %r, reference says %r" % (c.get("expect"), want))


def check_hw(p, data):
    f = "hardware-fingerprint.json"
    check_names(p, f, data["vectors"])
    check_names(p, f + "/invalid_namespaces", data["invalid_namespaces"])
    seen_hex = {}
    for v in data["vectors"]:
        w = "%s/%s" % (f, v.get("name"))
        if v.get("source") not in ref.SOURCES or v.get("strength") != ref.SOURCES.get(v.get("source")):
            p.add(w, "bad source or strength")
            continue
        if not UUID_RE.fullmatch(v.get("namespace", "")):
            p.add(w, "namespace must be a lowercase UUID in a valid vector")
            continue
        if not HEX64.fullmatch(v.get("fingerprint", "")):
            p.add(w, "fingerprint must be 64 lowercase hex")
        if not isinstance(v.get("value"), str) or v["value"] != v["value"].strip(ref.WS) or v["value"] == "":
            p.add(w, "value must be a non-empty trimmed string")
            continue
        if v["canonical"] != ref.hw_canonical(v["namespace"], v["source"], v["value"]):
            p.add(w, "canonical differs from the reference")
        if v["fingerprint"] != ref.hw_fingerprint(v["namespace"], v["source"], v["value"]):
            p.add(w, "fingerprint differs from the reference")
        if v["fingerprint"] in seen_hex:
            p.add(w, "same fingerprint as %s" % seen_hex[v["fingerprint"]])
        seen_hex[v["fingerprint"]] = v["name"]
    for c in data["invalid_namespaces"]:
        w = "%s/invalid_namespaces/%s" % (f, c.get("name"))
        if c.get("expect") != "invalid-namespace":
            p.add(w, "expect must be invalid-namespace")
        try:
            ref.check_namespace(c["namespace"])
        except ref.InvalidNamespace:
            continue
        p.add(w, "the reference accepts namespace %r" % c["namespace"])


def check_metadata(p, data):
    f = "metadata.json"
    check_names(p, f, data["cases"])
    for c in data["cases"]:
        w = "%s/%s" % (f, c.get("name"))
        inp = c.get("input", {})
        if inp.get("kind") == "detected":
            if inp.get("source") not in ref.SOURCES or inp.get("strength") != ref.SOURCES[inp["source"]]:
                p.add(w, "bad source or strength")
                continue
        elif inp.get("kind") == "custom":
            if not isinstance(inp.get("value"), str):
                p.add(w, "custom input needs a string value")
                continue
        else:
            p.add(w, "input.kind must be detected or custom")
            continue
        caller = c.get("caller_metadata", "absent")
        if caller == "absent" or not (caller is None or isinstance(caller, dict)):
            p.add(w, "caller_metadata must be an object or null")
            continue
        kind, val = ref.activation_metadata(inp["kind"], inp.get("source"), inp.get("strength"), caller)
        want = c.get("expect", {})
        if kind == "metadata" and want != {"metadata": val}:
            p.add(w, "metadata differs from the reference")
        if kind == "error" and want != {"error": val}:
            p.add(w, "error differs from the reference")
        if kind == "metadata" and inp["kind"] == "custom" and inp["value"].strip() and inp["value"].strip() in json.dumps(want):
            p.add(w, "the custom fingerprint leaked into metadata")


def check_tree(p, name, m):
    w = "linux-tree/" + name
    for k in ("name", "description", "dirs", "files", "symlinks", "expect"):
        if k not in m:
            p.add(w, "missing field %s" % k)
            return
    if m["name"] + ".json" != name:
        p.add(w, "name does not match the file name")
    fx = m.get("files_hex", {})
    for path, hx in fx.items():
        if not isinstance(hx, str) or not HEX.fullmatch(hx):
            p.add(w, "files_hex %s must be lowercase hex" % path)
            return
    if set(fx) & set(m["files"]):
        p.add(w, "path in both files and files_hex")
        return
    paths = list(m["dirs"]) + list(m["files"]) + list(fx) + list(m["symlinks"])
    for path in paths:
        if not ref.safe_rel_path(path):
            p.add(w, "unsafe path %r" % path)
            return
    for path, target in m["symlinks"].items():
        if target.startswith("/") or not target:
            p.add(w, "symlink target must be relative: %s -> %s" % (path, target))
            return
    for path in list(m["files"]) + list(fx) + list(m["symlinks"]):
        parts = path.split("/")
        for i in range(1, len(parts)):
            if "/".join(parts[:i]) in m["symlinks"]:
                p.add(w, "%s lies below the symlink %s" % (path, "/".join(parts[:i])))
                return
    overlap = (set(m["files"]) | set(fx)) & set(m["symlinks"])
    if overlap:
        p.add(w, "path is both file and symlink: %s" % sorted(overlap)[0])
        return
    for text in m["files"].values():
        if any(ord(ch) >= 0x80 for ch in text):
            p.add(w, "file contents must be ASCII")
    with tempfile.TemporaryDirectory(prefix="hwfp-val-") as tmp:
        root = os.path.realpath(tmp)
        try:
            ref.materialise(m, root)
        except (OSError, AssertionError) as exc:
            p.add(w, "cannot materialise: %s" % exc)
            return
        for path in m["symlinks"]:
            real = os.path.realpath(os.path.join(root, path))
            if not real.startswith(root + os.sep):
                p.add(w, "symlink escapes the root: %s" % path)
            elif not os.path.exists(real):
                p.add(w, "dangling symlink: %s" % path)
        for label, obj in m["expect"].items():
            if label not in ref.SOURCES or label == "platform-uuid":
                p.add(w, "expect label %r is not a Linux source label" % label)
                continue
            r = check_res_obj(p, "%s/expect/%s" % (w, label), obj)
            got = ref.READERS[label](root)
            if r is not None and r != got:
                p.add(w, "%s: file says %r, reference says %r" % (label, r, got))
        for d in m.get("detect", []):
            dw = "%s/detect/%s" % (w, d.get("name"))
            e = d["expect"]
            try:
                res = ref.linux_detect(root, d["namespace"], d["sources"], d["allow_os_install_ids"])
            except ref.InvalidNamespace:
                if e != {"error": "invalid-namespace"}:
                    p.add(dw, "file says %r, reference says invalid-namespace" % (e,))
                continue
            except ref.InvalidOptions:
                if e != {"error": "invalid-options"}:
                    p.add(dw, "file says %r, reference says invalid-options" % (e,))
                continue
            if res["ok"]:
                want = {"fingerprint": res["fingerprint"], "source": res["source"], "strength": res["strength"]}
                if not HEX64.fullmatch(e.get("fingerprint", "")):
                    p.add(dw, "fingerprint must be 64 lowercase hex")
            else:
                for rr in e.get("reasons", []):
                    if rr.get("reason") not in ref.REASONS or rr.get("source") not in ref.SOURCES:
                        p.add(dw, "bad source or reason in reasons")
                want = {"error": "no-usable-source", "reasons": res["reasons"]}
            if e != want:
                p.add(dw, "file says %r, reference says %r" % (e, want))
    if m.get("detect"):
        check_names(p, w + "/detect", m["detect"])
    for i in m.get("interpretation", []):
        if not INTERP_RE.fullmatch(i):
            p.add(w, "bad interpretation id %r" % i)


def readme_interpretation_ids(vectors_dir):
    path = os.path.join(vectors_dir, "README.md")
    if not os.path.exists(path):
        return None
    with open(path, "r", encoding="utf-8") as fh:
        return set(re.findall(r"\*\*(I[0-9]+)\*\*", fh.read()))


def referenced_ids(obj):
    found = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == "interpretation" and isinstance(v, list):
                found.update(v)
            else:
                found |= referenced_ids(v)
    elif isinstance(obj, list):
        for v in obj:
            found |= referenced_ids(v)
    return found


def validate_dir(vectors_dir, fixture=None):
    p = Problems()
    expected_files = ("smbios.json", "smbios-raw.json", "linux-udev.json", "placeholders.json", "normalise.json",
                      "hardware-fingerprint.json", "metadata.json", "detector.json", "windows-buffers.json")
    loaded = {}
    for f in expected_files:
        path = os.path.join(vectors_dir, f)
        if not os.path.exists(path):
            p.add(f, "missing file")
            continue
        loaded[f] = load(path)
        if "_spec" not in loaded[f]:
            p.add(f, "missing _spec")
        check_no_nul(p, f, loaded[f])
    checkers = {"smbios.json": check_smbios, "smbios-raw.json": check_smbios_raw, "linux-udev.json": check_udev,
                "placeholders.json": check_placeholders, "normalise.json": check_normalise,
                "hardware-fingerprint.json": check_hw, "metadata.json": check_metadata, "detector.json": check_detector,
                "windows-buffers.json": check_windows}
    for f, fn in checkers.items():
        if f in loaded:
            fn(p, loaded[f])
    tree_dir = os.path.join(vectors_dir, "linux-tree")
    names = sorted(n for n in os.listdir(tree_dir)) if os.path.isdir(tree_dir) else []
    if not names:
        p.add("linux-tree", "no manifests")
    for n in names:
        if not n.endswith(".json"):
            p.add("linux-tree/" + n, "unexpected file")
            continue
        m = load(os.path.join(tree_dir, n))
        loaded["linux-tree/" + n] = m
        check_no_nul(p, n, m)
        check_tree(p, n, m)
    lower = [n.lower() for n in names]
    if len(set(lower)) != len(lower):
        p.add("linux-tree", "case-duplicate manifest names")
    if fixture:
        try:
            ref.selfcheck_compute(fixture)
        except AssertionError as exc:
            p.add("self-check", str(exc))
    defined = readme_interpretation_ids(vectors_dir)
    if defined is not None:
        for i in sorted(referenced_ids(loaded)):
            if i not in defined:
                p.add("README.md", "interpretation %s is referenced by a case but not defined" % i)
    return p


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    fixture = None
    if "--fixture" in sys.argv:
        fixture = sys.argv[sys.argv.index("--fixture") + 1]
        args = [a for a in args if a != fixture]
    d = args[0] if args else os.path.dirname(HERE)
    problems = validate_dir(os.path.abspath(d), fixture)
    for line in problems:
        print("INVALID:", line)
    if problems:
        sys.exit(1)
    print("ok")


if __name__ == "__main__":
    main()
