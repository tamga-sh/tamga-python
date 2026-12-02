"""detector.json: Detector behaviour over mocked source readers, per platform.

`readers` maps a reader key to the finished result that reader returns (already normalised and
placeholder-gated). A reader key that is not listed is never read by the case. On Windows the
`smbios-serial` source is built from two reader keys, `smbios-system-serial` then `smbios-board-serial`.
"""

import ref

NS1 = "3f2b8c1e-9d4a-4e6f-a1b2-c3d4e5f60718"
NS2 = "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11"


def V(x):
    return ("value", x)


def R(x):
    return ("reason", x)


SU = V("4c4c4544-0042-3510-8039-b7c04f594d32")
PU = V("9f1e3c5a-2b7d-4e8f-a6c1-0d2e4f6a8b1c")
SYS = V("SYS-SERIAL-1")
BRD = V("BRD-SERIAL-1")
DISK = V("S3Z9NB0K123456")
MAC = V("52:54:00:12:34:56")
MID = V("6a1b2c3d4e5f60718293a4b5c6d7e8f9")
PLACEHOLDER = R("placeholder")
MISSING = R("missing")
DENIED = R("permission-denied")
IOERR = R("io-error")
NOTHERE = R("not-on-this-platform")


def build():
    cases = []

    def add(name, platform, readers, expect, ns=NS1, sources=None, allow=False, note=None, interp=None):
        cases.append({"name": name, "platform": platform, "namespace": ns, "sources": sources,
                      "allow_os_install_ids": allow, "readers": readers, "_expect": expect, "note": note,
                      "interpretation": interp})

    ok = lambda src, value=None: ("ok", src, value)  # noqa: E731
    err = lambda *pairs, reason=None: ("err", list(pairs), reason)  # noqa: E731

    # ------------------------------------------------------------------ Windows
    W = "windows"
    allw = {"smbios-system-uuid": SU, "smbios-system-serial": SYS, "smbios-board-serial": BRD,
            "boot-disk-serial": DISK, "permanent-mac": MAC, "os-machine-id": MID}
    add("windows_all_usable_uuid_wins", W, allw, ok("smbios-system-uuid", SU))
    add("windows_all_usable_other_namespace", W, allw, ok("smbios-system-uuid", SU), ns=NS2)
    add("windows_uuid_placeholder_system_serial_next", W, dict(allw, **{"smbios-system-uuid": PLACEHOLDER}),
        ok("smbios-serial", SYS))
    add("windows_uuid_permission_denied_system_serial_next", W, dict(allw, **{"smbios-system-uuid": DENIED}),
        ok("smbios-serial", SYS))
    add("windows_uuid_missing_system_serial_next", W, dict(allw, **{"smbios-system-uuid": MISSING}), ok("smbios-serial", SYS))
    add("windows_serial_chain_system_wins_over_board", W, dict(allw, **{"smbios-system-uuid": MISSING}),
        ok("smbios-serial", SYS), note="both serials usable: the system serial, not the board serial", interp=["I12"])
    add("windows_serial_chain_system_placeholder_board_used", W,
        dict(allw, **{"smbios-system-uuid": MISSING, "smbios-system-serial": PLACEHOLDER}),
        ok("smbios-serial", BRD), note="a wrong implementation without the chain would fall to boot-disk-serial", interp=["I12"])
    add("windows_serial_chain_system_missing_board_used", W,
        dict(allw, **{"smbios-system-uuid": MISSING, "smbios-system-serial": MISSING}), ok("smbios-serial", BRD), interp=["I12"])
    add("windows_serial_chain_system_io_error_board_used", W,
        dict(allw, **{"smbios-system-uuid": MISSING, "smbios-system-serial": IOERR}), ok("smbios-serial", BRD), interp=["I12"])
    add("windows_serial_chain_board_read_only_if_needed", W,
        {"smbios-system-uuid": MISSING, "smbios-system-serial": SYS}, ok("smbios-serial", SYS),
        note="no board reader is listed: it must not be read when the system serial is usable")
    add("windows_serial_chain_both_unusable_falls_to_disk", W,
        dict(allw, **{"smbios-system-uuid": MISSING, "smbios-system-serial": PLACEHOLDER, "smbios-board-serial": PLACEHOLDER}),
        ok("boot-disk-serial", DISK))
    add("windows_mixed_reasons_system_placeholder_board_missing", W,
        {"smbios-system-uuid": MISSING, "smbios-system-serial": PLACEHOLDER, "smbios-board-serial": MISSING,
         "boot-disk-serial": MISSING, "permanent-mac": MISSING},
        err(("smbios-system-uuid", "missing"), ("smbios-serial", "placeholder"), ("boot-disk-serial", "missing"),
            ("permanent-mac", "missing")),
        note="the reason of the serial chain is the system serial's (both candidates always exist on Windows)", interp=["I12", "I24"])
    add("windows_mixed_reasons_system_missing_board_placeholder", W,
        {"smbios-system-uuid": MISSING, "smbios-system-serial": MISSING, "smbios-board-serial": PLACEHOLDER,
         "boot-disk-serial": MISSING, "permanent-mac": MISSING},
        err(("smbios-system-uuid", "missing"), ("smbios-serial", "missing"), ("boot-disk-serial", "missing"),
            ("permanent-mac", "missing")), interp=["I12", "I24"])
    add("windows_mixed_reasons_system_io_error_board_placeholder", W,
        {"smbios-system-uuid": DENIED, "smbios-system-serial": IOERR, "smbios-board-serial": PLACEHOLDER,
         "boot-disk-serial": DENIED, "permanent-mac": IOERR},
        err(("smbios-system-uuid", "permission-denied"), ("smbios-serial", "io-error"),
            ("boot-disk-serial", "permission-denied"), ("permanent-mac", "io-error")), interp=["I12", "I24"])
    add("windows_mixed_reasons_system_permission_denied_board_missing", W,
        {"smbios-system-uuid": PLACEHOLDER, "smbios-system-serial": DENIED, "smbios-board-serial": MISSING,
         "boot-disk-serial": MISSING, "permanent-mac": PLACEHOLDER},
        err(("smbios-system-uuid", "placeholder"), ("smbios-serial", "permission-denied"), ("boot-disk-serial", "missing"),
            ("permanent-mac", "placeholder")), interp=["I12", "I24"])
    add("windows_disk_after_smbios_fails", W,
        dict(allw, **{"smbios-system-uuid": MISSING, "smbios-system-serial": MISSING, "smbios-board-serial": MISSING}),
        ok("boot-disk-serial", DISK))
    add("windows_mac_after_disk_fails", W,
        dict(allw, **{"smbios-system-uuid": MISSING, "smbios-system-serial": MISSING, "smbios-board-serial": MISSING,
                      "boot-disk-serial": MISSING}), ok("permanent-mac", MAC))
    nohw = {"smbios-system-uuid": MISSING, "smbios-system-serial": MISSING, "smbios-board-serial": MISSING,
            "boot-disk-serial": MISSING, "permanent-mac": MISSING, "os-machine-id": MID}
    add("windows_only_os_id_without_opt_in", W, nohw,
        err(("smbios-system-uuid", "missing"), ("smbios-serial", "missing"), ("boot-disk-serial", "missing"),
            ("permanent-mac", "missing")), note="os-machine-id is not tried, so it is not listed")
    add("windows_only_os_id_with_opt_in", W, nohw, ok("os-machine-id", MID), allow=True)
    add("windows_opt_in_does_not_promote_os_id", W, allw, ok("smbios-system-uuid", SU), allow=True)
    add("windows_opt_in_all_fail", W,
        dict(nohw, **{"os-machine-id": PLACEHOLDER}),
        err(("smbios-system-uuid", "missing"), ("smbios-serial", "missing"), ("boot-disk-serial", "missing"),
            ("permanent-mac", "missing"), ("os-machine-id", "placeholder")), allow=True)
    add("windows_pin_mac_only", W, allw, ok("permanent-mac", MAC), sources=["permanent-mac"])
    add("windows_pin_disk_then_uuid", W, allw, ok("boot-disk-serial", DISK), sources=["boot-disk-serial", "smbios-system-uuid"])
    add("windows_pin_uuid_then_disk_uuid_unusable", W, dict(allw, **{"smbios-system-uuid": PLACEHOLDER}),
        ok("boot-disk-serial", DISK), sources=["smbios-system-uuid", "boot-disk-serial"])
    add("windows_pin_smbios_serial_uses_the_chain", W,
        dict(allw, **{"smbios-system-serial": PLACEHOLDER}), ok("smbios-serial", BRD), sources=["smbios-serial"], interp=["I12"])
    add("windows_pin_unusable_lists_only_pin", W, dict(allw, **{"boot-disk-serial": PLACEHOLDER}),
        err(("boot-disk-serial", "placeholder")), sources=["boot-disk-serial"])
    add("windows_pin_os_id_with_opt_in", W, allw, ok("os-machine-id", MID), sources=["os-machine-id"], allow=True)
    add("windows_pin_macos_source_not_on_this_platform", W, allw, err(("platform-uuid", "not-on-this-platform")),
        sources=["platform-uuid"])
    add("windows_pin_macos_source_then_disk", W, allw, ok("boot-disk-serial", DISK), sources=["platform-uuid", "boot-disk-serial"])

    # ------------------------------------------------------------------ macOS
    A = "macos"
    mac_all = {"platform-uuid": PU, "smbios-serial": SYS}
    add("macos_platform_uuid_wins", A, mac_all, ok("platform-uuid", PU))
    add("macos_platform_uuid_placeholder_serial_next", A, dict(mac_all, **{"platform-uuid": PLACEHOLDER}), ok("smbios-serial", SYS))
    add("macos_platform_uuid_io_error_serial_next", A, dict(mac_all, **{"platform-uuid": IOERR}), ok("smbios-serial", SYS))
    add("macos_all_fail_default", A, {"platform-uuid": MISSING, "smbios-serial": PLACEHOLDER},
        err(("platform-uuid", "missing"), ("smbios-serial", "placeholder")))
    add("macos_opt_in_lists_os_id_as_not_on_this_platform", A, {"platform-uuid": MISSING, "smbios-serial": MISSING},
        err(("platform-uuid", "missing"), ("smbios-serial", "missing"), ("os-machine-id", "not-on-this-platform")), allow=True,
        note="macOS has no os-machine-id reader: it is tried and reported as not-on-this-platform")
    add("macos_pin_serial_only", A, mac_all, ok("smbios-serial", SYS), sources=["smbios-serial"])
    add("macos_pin_linux_source", A, mac_all, err(("boot-disk-serial", "not-on-this-platform")), sources=["boot-disk-serial"])
    add("macos_pin_os_id_with_opt_in_is_not_available", A, mac_all, err(("os-machine-id", "not-on-this-platform")),
        sources=["os-machine-id"], allow=True)

    # ------------------------------------------------------------------ Linux
    L = "linux"
    lin = {"boot-disk-serial": DISK, "permanent-mac": MAC, "os-machine-id": MID, "smbios-system-uuid": SU, "smbios-serial": SYS}
    add("linux_default_disk_wins", L, lin, ok("boot-disk-serial", DISK))
    add("linux_default_ignores_smbios", L, dict(lin, **{"boot-disk-serial": MISSING, "permanent-mac": MISSING}),
        err(("boot-disk-serial", "missing"), ("permanent-mac", "missing")),
        note="the default Linux order never reads SMBIOS (D7), even when it is readable")
    add("linux_default_mac_after_disk", L, dict(lin, **{"boot-disk-serial": PLACEHOLDER}), ok("permanent-mac", MAC))
    add("linux_default_mac_after_io_error", L, dict(lin, **{"boot-disk-serial": IOERR}), ok("permanent-mac", MAC))
    add("linux_opt_in_os_id_last", L, dict(lin, **{"boot-disk-serial": MISSING, "permanent-mac": MISSING}), ok("os-machine-id", MID),
        allow=True)
    add("linux_opt_in_mac_before_os_id", L, dict(lin, **{"boot-disk-serial": MISSING}), ok("permanent-mac", MAC), allow=True)
    add("linux_no_opt_in_os_id_not_listed", L, dict(lin, **{"boot-disk-serial": MISSING, "permanent-mac": MISSING}),
        err(("boot-disk-serial", "missing"), ("permanent-mac", "missing")))
    add("linux_pin_smbios_uuid_root_service", L, lin, ok("smbios-system-uuid", SU), sources=["smbios-system-uuid"])
    add("linux_pin_smbios_uuid_permission_denied", L, dict(lin, **{"smbios-system-uuid": DENIED}),
        err(("smbios-system-uuid", "permission-denied")), sources=["smbios-system-uuid"],
        note="an unprivileged process pinning the SMBIOS UUID gets a clear reason")
    add("linux_pin_smbios_uuid_then_disk", L, dict(lin, **{"smbios-system-uuid": DENIED}), ok("boot-disk-serial", DISK),
        sources=["smbios-system-uuid", "boot-disk-serial"])
    add("linux_pin_smbios_serial", L, lin, ok("smbios-serial", SYS), sources=["smbios-serial"])
    add("linux_pin_order_mac_then_disk", L, lin, ok("permanent-mac", MAC), sources=["permanent-mac", "boot-disk-serial"])
    add("linux_pin_macos_source_then_disk", L, lin, ok("boot-disk-serial", DISK), sources=["platform-uuid", "boot-disk-serial"])
    add("linux_pin_only_macos_source", L, lin, err(("platform-uuid", "not-on-this-platform")), sources=["platform-uuid"])
    add("linux_pin_os_id_with_opt_in", L, lin, ok("os-machine-id", MID), sources=["os-machine-id"], allow=True)
    add("linux_all_reasons_listed_in_order", L,
        {"boot-disk-serial": IOERR, "permanent-mac": DENIED},
        err(("boot-disk-serial", "io-error"), ("permanent-mac", "permission-denied")))
    add("linux_opt_in_all_reasons_listed_in_order", L,
        {"boot-disk-serial": PLACEHOLDER, "permanent-mac": MISSING, "os-machine-id": IOERR},
        err(("boot-disk-serial", "placeholder"), ("permanent-mac", "missing"), ("os-machine-id", "io-error")), allow=True)

    # ------------------------------------------------------------------ mobile and others
    for plat in ("ios", "android"):
        add("%s_default_has_no_hardware_source" % plat, plat, {"os-machine-id": MID}, err(reason="not-on-this-platform"),
            note="nothing was tried: the attempts list is empty and the error carries the reason", interp=["I24"])
        add("%s_opt_in_uses_os_id" % plat, plat, {"os-machine-id": MID}, ok("os-machine-id", MID), allow=True)
        add("%s_opt_in_but_unusable" % plat, plat, {"os-machine-id": MISSING}, err(("os-machine-id", "missing")), allow=True)
        add("%s_pin_os_id_without_opt_in_is_invalid" % plat, plat, {"os-machine-id": MID}, ("invalid-options",),
            sources=["os-machine-id"])
        add("%s_pin_hardware_source_not_on_this_platform" % plat, plat, {}, err(("boot-disk-serial", "not-on-this-platform")),
            sources=["boot-disk-serial"])
    add("other_default_empty_attempts", "other", {}, err(reason="not-on-this-platform"), interp=["I24"])
    add("other_opt_in_still_empty", "other", {}, err(reason="not-on-this-platform"), allow=True, interp=["I24"])
    add("other_pin_lists_the_pin", "other", {}, err(("permanent-mac", "not-on-this-platform")), sources=["permanent-mac"])
    add("other_pin_os_id_with_opt_in_not_available", "other", {}, err(("os-machine-id", "not-on-this-platform")),
        sources=["os-machine-id"], allow=True)

    # ------------------------------------------------------------------ validation before any read
    ok_readers = {"boot-disk-serial": DISK, "permanent-mac": MAC, "os-machine-id": MID}
    bad_ns = (("uppercase_uuid", NS1.upper()), ("mixed_case_uuid", NS1[:8].upper() + NS1[8:]), ("slug", "acme-corp"),
              ("empty", ""), ("no_hyphens", NS1.replace("-", "")), ("braces", "{" + NS1 + "}"),
              ("trailing_space", NS1 + " "), ("fullwidth_digit", "３" + NS1[1:]))
    for tag, ns in bad_ns:
        add("invalid_namespace_%s_readers_would_succeed" % tag, L, ok_readers, ("invalid-namespace",), ns=ns,
            note="validated inside detect, before any reader is called", interp=["I24"])
    for tag, ns in bad_ns[:4]:
        add("invalid_namespace_%s_readers_all_unusable" % tag, L, {"boot-disk-serial": MISSING, "permanent-mac": MISSING},
            ("invalid-namespace",), ns=ns,
            note="a late check would report NoUsableSource here", interp=["I24"])
    add("invalid_namespace_windows_before_any_read", W, allw, ("invalid-namespace",), ns=NS1.upper(), interp=["I24"])
    add("invalid_namespace_macos_before_any_read", A, mac_all, ("invalid-namespace",), ns="acme", interp=["I24"])
    add("invalid_namespace_wins_over_invalid_pin", L, ok_readers, ("invalid-namespace",), ns="acme", sources=[],
        note="namespace is checked first, then the pin", interp=["I24"])
    add("invalid_namespace_with_valid_pin", L, ok_readers, ("invalid-namespace",), ns="", sources=["permanent-mac"], interp=["I24"])
    for tag, pin, allow in (("os_id_without_opt_in", ["os-machine-id"], False),
                            ("os_id_among_others_without_opt_in", ["boot-disk-serial", "os-machine-id"], False),
                            ("empty_pin", [], False), ("empty_pin_with_opt_in", [], True),
                            ("duplicate_pin", ["permanent-mac", "permanent-mac"], False),
                            ("duplicate_pin_non_adjacent", ["permanent-mac", "boot-disk-serial", "permanent-mac"], False),
                            ("unknown_label", ["disk"], False), ("unknown_label_uppercase", ["Boot-Disk-Serial"], False),
                            ("unknown_label_after_valid", ["boot-disk-serial", "nope"], False),
                            ("empty_string_label", [""], False)):
        add("invalid_options_%s" % tag, L, ok_readers, ("invalid-options",), sources=pin, allow=allow,
            note="refused before any read", interp=["I24"])
    add("invalid_options_windows_os_id_without_opt_in", W, allw, ("invalid-options",), sources=["os-machine-id"], interp=["I24"])
    add("invalid_options_macos_empty_pin", A, mac_all, ("invalid-options",), sources=[], interp=["I24"])
    add("valid_pin_listing_unavailable_label_is_not_invalid", L, ok_readers, ok("boot-disk-serial", DISK),
        sources=["platform-uuid", "boot-disk-serial"], note="a label that exists but not on this OS is not an options error")
    return cases


def finalise(cases):
    out = []
    for c in cases:
        readers = c["readers"]
        read_log = []

        def read(key, readers=readers, log=read_log):
            log.append(key)
            return readers[key]

        exp = c["_expect"]
        kind = exp[0]
        try:
            res = ref.detect(c["platform"], read, c["namespace"], c["sources"], c["allow_os_install_ids"])
            raised = None
        except ref.InvalidNamespace:
            raised = "invalid-namespace"
        except ref.InvalidOptions:
            raised = "invalid-options"
        if kind in ("invalid-namespace", "invalid-options"):
            assert raised == kind, (c["name"], raised)
            assert read_log == [], c["name"]
            expect = {"error": kind, "reads": 0}
        else:
            assert raised is None, (c["name"], raised)
            if kind == "ok":
                assert res["ok"] and res["source"] == exp[1], (c["name"], res)
                value = exp[2][1]
                assert res["fingerprint"] == ref.hw_fingerprint(c["namespace"], exp[1], value), c["name"]
                expect = {"fingerprint": res["fingerprint"], "source": res["source"], "strength": res["strength"]}
            else:
                reasons = [{"source": s, "reason": r} for s, r in exp[1]]
                assert not res["ok"] and res["reasons"] == reasons, (c["name"], res, reasons)
                expect = {"error": "no-usable-source", "reasons": reasons}
                if exp[2] is not None:
                    assert res.get("reason") == exp[2], c["name"]
                    expect["reason"] = exp[2]
                else:
                    assert "reason" not in res, c["name"]
        entry = {"name": c["name"], "platform": c["platform"], "namespace": c["namespace"], "sources": c["sources"],
                 "allow_os_install_ids": c["allow_os_install_ids"],
                 "readers": {k: {v[0]: v[1]} for k, v in readers.items()}, "expect": expect}
        if c["note"]:
            entry["note"] = c["note"]
        if c["interpretation"]:
            entry["interpretation"] = c["interpretation"]
        out.append(entry)
    return out
