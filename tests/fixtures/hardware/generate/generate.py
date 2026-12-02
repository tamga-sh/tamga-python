#!/usr/bin/env python3
"""Generate the tamga-hw-v1 shared vectors. Python standard library only; no SDK code.

Usage:  python3 generate.py [--out DIR] [--fixture PATH]

Writes ../*.json and ../linux-tree/*.json, then self-checks the v1 compute rule against the
existing fingerprint.json fixture and re-validates every written file (validate.py).
The output is deterministic: running it twice gives identical bytes.
"""

import argparse
import hashlib
import json
import os
import shutil
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import linux_cases  # noqa: E402
import detector_cases  # noqa: E402
import linux_cases2  # noqa: E402
import linux_cases3  # noqa: E402
import misc_cases  # noqa: E402
import raw_cases  # noqa: E402
import ref  # noqa: E402
import smbios_cases  # noqa: E402
import validate  # noqa: E402
import windows_cases  # noqa: E402

DEFAULT_OUT = os.path.dirname(HERE)
SDK_ROOT = os.path.abspath(os.path.join(HERE, "..", "..", "..", "..", ".."))
FIXTURE_CANDIDATES = [
    "tamga-rust/tests/fixtures/fingerprint/fingerprint.json",
    "tamga-c/tests/fixtures/fingerprint/fingerprint.json",
    "tamga-python/tests/fixtures/fingerprint/fingerprint.json",
]


def dump(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(obj, fh, indent=2, ensure_ascii=True)
        fh.write("\n")


def j(res):
    return {res[0]: res[1]}


def write_manifest(out):
    """sha256 of every file under the vectors folder, in `shasum -a 256` format, sorted by path.
    FROZEN (created by the orchestrator), __pycache__ and the manifest itself are excluded."""
    lines = []
    for dirpath, dirnames, filenames in os.walk(out):
        dirnames[:] = [d for d in dirnames if d != "__pycache__"]
        for name in filenames:
            rel = os.path.relpath(os.path.join(dirpath, name), out).replace(os.sep, "/")
            if rel in ("FROZEN", "MANIFEST.sha256") or name.endswith(".pyc"):
                continue
            with open(os.path.join(dirpath, name), "rb") as fh:
                lines.append((rel, hashlib.sha256(fh.read()).hexdigest()))
    lines.sort(key=lambda t: t[0].encode("utf-8"))
    with open(os.path.join(out, "MANIFEST.sha256"), "w", encoding="utf-8", newline="\n") as fh:
        for rel, digest in lines:
            fh.write("%s  %s\n" % (digest, rel))
    return len(lines)


def find_fixture(explicit):
    if explicit:
        return explicit
    for rel in FIXTURE_CANDIDATES:
        p = os.path.join(SDK_ROOT, rel)
        if os.path.exists(p):
            return p
    raise SystemExit("v1 fixture not found; pass --fixture PATH to an SDK's fingerprint.json")


def finalise_tree(t):
    """Turn the builder into a manifest; resolve detect expectations with the reference model."""
    manifest = {
        "name": t.name,
        "description": t.description,
        "dirs": sorted(t.dirs),
        "files": dict(sorted(t.files.items())),
        "symlinks": dict(sorted(t.links.items())),
        "expect": dict(sorted(t.expect.items())),
    }
    if t.hex:
        manifest["files_hex"] = dict(sorted(t.hex.items()))
    if t.interp:
        manifest["interpretation"] = sorted(set(t.interp))
    detect = []
    with tempfile.TemporaryDirectory(prefix="hwfp-gen-") as tmp:
        root = os.path.realpath(tmp)
        ref.materialise(manifest, root)
        for d in t.detect:
            kind = d["_expect"][0]
            want = d["_expect"][1] if len(d["_expect"]) > 1 else None
            entry = {"name": d["name"], "namespace": d["namespace"], "sources": d["sources"],
                     "allow_os_install_ids": d["allow_os_install_ids"]}
            try:
                res = ref.linux_detect(root, d["namespace"], d["sources"], d["allow_os_install_ids"])
                raised = None
            except ref.InvalidNamespace:
                raised = "invalid-namespace"
            except ref.InvalidOptions:
                raised = "invalid-options"
            if kind in ("invalid-namespace", "invalid-options"):
                assert raised == kind, (t.name, d["name"], raised)
                entry["expect"] = {"error": kind}
            elif kind == "ok":
                assert raised is None, (t.name, d["name"], raised)
                assert res["ok"] and res["source"] == want, (t.name, d["name"], res)
                entry["expect"] = {"fingerprint": res["fingerprint"], "source": res["source"], "strength": res["strength"]}
            else:
                assert raised is None, (t.name, d["name"], raised)
                reasons = [{"source": s, "reason": r} for s, r in want]
                assert not res["ok"] and res["reasons"] == reasons, (t.name, d["name"], res, reasons)
                entry["expect"] = {"error": "no-usable-source", "reasons": reasons}
            if d["note"]:
                entry["note"] = d["note"]
            detect.append(entry)
    if detect:
        manifest["detect"] = detect
    return manifest


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=DEFAULT_OUT)
    ap.add_argument("--fixture", default=None)
    args = ap.parse_args()

    fixture = find_fixture(args.fixture)
    vectors, rejected = ref.selfcheck_compute(fixture)
    print("self-check: reproduced %d v1 vectors and %d rejections from %s" % (vectors, rejected, os.path.basename(os.path.dirname(fixture))))

    out = os.path.abspath(args.out)
    tree_dir = os.path.join(out, "linux-tree")
    if os.path.isdir(tree_dir):
        for name in os.listdir(tree_dir):
            if name.endswith(".json"):
                os.remove(os.path.join(tree_dir, name))

    smbios = smbios_cases.build()
    dump(os.path.join(out, "smbios-raw.json"), {"_spec": validate.SPECS["smbios-raw.json"], "cases": [
        dict(c, expect={k: j(v) for k, v in c["expect"].items()}) for c in raw_cases.build()]})
    dump(os.path.join(out, "detector.json"), {"_spec": validate.SPECS["detector.json"],
                                              "cases": detector_cases.finalise(detector_cases.build())})
    dump(os.path.join(out, "windows-buffers.json"), {
        "_spec": validate.SPECS["windows-buffers.json"],
        "storage_descriptors": windows_cases.serial_cases(),
        "disk_extents": windows_cases.extent_cases(),
        "adapters": windows_cases.adapter_cases(),
    })
    dump(os.path.join(out, "smbios.json"), {
        "_spec": validate.SPECS["smbios.json"],
        "cases": [dict(c, expect={k: j(v) for k, v in c["expect"].items()}) for c in smbios],
    })
    dump(os.path.join(out, "linux-udev.json"), {"_spec": validate.SPECS["linux-udev.json"], "cases": linux_cases.udev_cases() + linux_cases3.udev_byte_cases()})

    trees = (linux_cases.disk_trees() + linux_cases2.all_trees() + linux_cases3.marker_trees() + linux_cases3.byte_trees()
             + linux_cases3.detect_validation_trees())
    for t in trees:
        dump(os.path.join(tree_dir, t.name + ".json"), finalise_tree(t))

    lists = {"uuids": list(ref.PLACEHOLDER_UUIDS), "strings": list(ref.PLACEHOLDER_STRINGS)}
    dump(os.path.join(out, "placeholders.json"), {"_spec": validate.SPECS["placeholders.json"], "lists": lists,
                                                  "cases": misc_cases.placeholder_cases()})
    dump(os.path.join(out, "normalise.json"), {"_spec": validate.SPECS["normalise.json"], "cases": misc_cases.normalise_cases()})
    dump(os.path.join(out, "hardware-fingerprint.json"), {
        "_spec": validate.SPECS["hardware-fingerprint.json"],
        "vectors": misc_cases.hw_vectors(),
        "invalid_namespaces": misc_cases.invalid_namespaces(),
    })
    dump(os.path.join(out, "metadata.json"), {"_spec": validate.SPECS["metadata.json"], "cases": misc_cases.metadata_cases()})

    problems = validate.validate_dir(out, fixture)
    if problems:
        for p in problems:
            print("INVALID:", p)
        sys.exit(1)
    print("all files validated")
    print("manifest: %d files" % write_manifest(out))


if __name__ == "__main__":
    main()
