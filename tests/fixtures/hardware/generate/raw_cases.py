"""smbios-raw.json: cases that include the 8-byte RawSMBIOSData header (GetSystemFirmwareTable 'RSMB')."""

import struct

import smbios_cases as sc

U, M, P = sc.U, sc.M, sc.P


def raw(table, major, minor, used20=0, dmi_rev=0, length=None):
    """Used20CallingMethod, Major, Minor, DmiRevision, Length (u32 LE), table."""
    n = len(table) if length is None else length
    return bytes([used20, major, minor, dmi_rev]) + struct.pack("<I", n) + table


def case(name, rawbytes, uuid, sserial, bserial, note=None, interp=None):
    c = {"name": name, "raw_hex": rawbytes.hex(),
         "expect": {"system_uuid": uuid, "system_serial": sserial, "board_serial": bserial}}
    if note:
        c["note"] = note
    if interp:
        c["interpretation"] = interp
    return c


def build():
    out = []
    add = out.append
    t1 = sc.type1(sc.UUID_A, 4, sc.S1 + [b"SYS-RAW"])
    t2 = sc.type2(4, [b"a", b"b", b"c", b"BSN-RAW"])
    std = sc.type0() + t1 + t2 + sc.END
    nolast = sc.type0() + t2  # no type-1 structure at all, and no end marker

    add(case("header_v2_4_rfc_order", raw(std, 2, 4), U(sc.UUID_A_RFC), U("SYS-RAW"), U("BSN-RAW")))
    add(case("header_v2_6_mixed_endian", raw(std, 2, 6), U(sc.UUID_A_MIXED), U("SYS-RAW"), U("BSN-RAW")))
    add(case("header_v2_7_used20_set", raw(std, 2, 7, used20=1), U(sc.UUID_A_MIXED), U("SYS-RAW"), U("BSN-RAW"),
             "Used20CallingMethod is ignored"))
    add(case("header_v3_0_swaps", raw(std, 3, 0), U(sc.UUID_A_MIXED), U("SYS-RAW"), U("BSN-RAW"),
             "major/minor read from bytes 1 and 2; (3,0) swaps although the minor is 0"))
    add(case("header_v3_2_dmi_revision_ignored", raw(std, 3, 2, dmi_rev=0x01), U(sc.UUID_A_MIXED), U("SYS-RAW"), U("BSN-RAW")))
    add(case("header_v2_4_dmi_revision_6_must_not_swap", raw(std, 2, 4, dmi_rev=0x06), U(sc.UUID_A_RFC), U("SYS-RAW"), U("BSN-RAW"),
             "DmiRevision (byte 3) is not the minor version"))
    add(case("header_v2_4_with_used20_and_dmi_revision", raw(std, 2, 4, used20=1, dmi_rev=0x24), U(sc.UUID_A_RFC),
             U("SYS-RAW"), U("BSN-RAW")))
    add(case("header_v2_5_boundary_no_swap", raw(std, 2, 5), U(sc.UUID_A_RFC), U("SYS-RAW"), U("BSN-RAW")))
    add(case("header_major_4_minor_2_swaps", raw(std, 4, 2), U(sc.UUID_A_MIXED), U("SYS-RAW"), U("BSN-RAW"),
             "(4,2) >= (2,6): swaps; a reader with major and minor exchanged sees (2,4) and does not"))
    add(case("header_major_2_minor_4_does_not_swap", raw(std, 2, 4), U(sc.UUID_A_RFC), U("SYS-RAW"), U("BSN-RAW"),
             "a reader with major and minor exchanged sees (4,2) and swaps"))
    add(case("header_v2_255_255_swaps", raw(std, 2, 255), U(sc.UUID_A_MIXED), U("SYS-RAW"), U("BSN-RAW")))

    # The Length bound
    extra = sc.type1(sc.UUID_B, 4, sc.S1 + [b"BEYOND"])
    add(case("length_bound_ignores_bytes_after_length", raw(nolast, 2, 4) + extra, M, M, U("BSN-RAW"),
             "a valid type-1 structure follows the table but lies beyond Length: it must not be read", ["I23"]))
    add(case("length_bound_trailing_zero_padding", raw(sc.type0() + t1 + t2, 2, 4) + b"\x00" * 64,
             U(sc.UUID_A_RFC), U("SYS-RAW"), U("BSN-RAW"), None, ["I23"]))
    cut = sc.type0() + t1 + t2
    add(case("length_cuts_last_structure", raw(cut, 2, 4, length=len(cut) - 3), U(sc.UUID_A_RFC), U("SYS-RAW"), M,
             "Length ends inside the type-2 structure although the buffer holds all of it", ["I23", "I3"]))
    add(case("length_cuts_inside_type1_string_set", raw(cut, 2, 4, length=len(sc.type0()) + len(t1) - 2), M, M, M,
             "Length ends inside the type-1 string set although the buffer holds all of it", ["I23", "I3"]))
    add(case("length_zero_table_present", raw(std, 2, 4, length=0), M, M, M, None, ["I23"]))
    add(case("length_larger_than_buffer_is_clamped", raw(std, 2, 4, length=len(std) + 1), U(sc.UUID_A_RFC),
             U("SYS-RAW"), U("BSN-RAW"), "Length past the end of the buffer: the available bytes are the table", ["I23"]))
    add(case("length_0xffffffff_is_clamped", raw(std, 2, 4, length=0xFFFFFFFF), U(sc.UUID_A_RFC), U("SYS-RAW"),
             U("BSN-RAW"), None, ["I23"]))
    add(case("length_high_bytes_set_is_clamped", raw(std, 2, 4, length=0x00010000 + len(std)), U(sc.UUID_A_RFC),
             U("SYS-RAW"), U("BSN-RAW"), None, ["I23"]))
    add(case("length_is_little_endian_not_big_endian", raw(nolast, 2, 4) + extra, M, M, U("BSN-RAW"),
             "read big-endian, Length would be huge and the structure beyond it would be read", ["I23"]))
    add(case("length_exact_with_end_marker_and_trailing_type1", raw(std, 2, 4) + extra, U(sc.UUID_A_RFC), U("SYS-RAW"),
             U("BSN-RAW"), "bytes after Length are ignored even when they look like a structure"))

    # Short buffers
    for n in range(0, 8):
        add(case("buffer_shorter_than_header_%d" % n, raw(std, 2, 4)[:n], M, M, M, None, ["I23"]))
    add(case("header_only_length_zero", raw(b"", 2, 4), M, M, M, None, ["I23"]))
    add(case("header_only_length_nonzero", raw(b"", 2, 4, length=100), M, M, M, None, ["I23"]))
    add(case("table_one_byte", raw(b"\x01", 2, 4), M, M, M, None, ["I23"]))

    # Header plus table combinations of cases from smbios.json
    for name, table, ver, uuid, ss, bs in (
        ("placeholder_uuid_v2_4", sc.std(sc.ZERO), (2, 4), P, M, M),
        ("placeholder_uuid_v2_6", sc.std(sc.PH_03), (2, 6), P, M, M),
        ("placeholder_serials", sc.std(sc.UUID_A, 4, [b"None"], 4, [b"Base Board Serial Number"]), (2, 4),
         U(sc.UUID_A_RFC), P, P),
        ("system_placeholder_board_good", sc.std(sc.UUID_A, 4, [b"System Serial Number"], 4, [b"BSN-9"]), (2, 7),
         U(sc.UUID_A_MIXED), P, U("BSN-9")),
        ("truncated_type1_string_set", sc.type0() + t1[:-1], (2, 4), M, M, M),
        ("no_type1", sc.type0() + t2 + sc.END, (2, 4), M, M, U("BSN-RAW")),
        ("empty_table_with_end_marker_only", sc.END, (2, 4), M, M, M),
    ):
        add(case("wrapped_" + name, raw(table, *ver, used20=1, dmi_rev=0x07), uuid, ss, bs))
    return out
