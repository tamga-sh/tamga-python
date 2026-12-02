"""smbios.json cases. Expectations are written by hand; generate.py cross-checks them with ref.py."""

import struct

U = lambda x: ("value", x)  # noqa: E731
M = ("reason", "missing")
P = ("reason", "placeholder")

UUID_A = bytes.fromhex("4c4c454400423510" "8039b7c04f594d32")
UUID_A_RFC = "4c4c4544-0042-3510-8039-b7c04f594d32"
UUID_A_MIXED = "44454c4c-4200-1035-8039-b7c04f594d32"
UUID_B = bytes.fromhex("deadbeefcafebabe" "0123456789abcdef")
UUID_B_RFC = "deadbeef-cafe-babe-0123-456789abcdef"
UUID_B_MIXED = "efbeadde-feca-beba-0123-456789abcdef"
UUID_C = bytes.fromhex("0102030405060708" "090a0b0c0d0e0f10")
UUID_C_RFC = "01020304-0506-0708-090a-0b0c0d0e0f10"
UUID_C_MIXED = "04030201-0605-0807-090a-0b0c0d0e0f10"

PH_03 = bytes.fromhex("0300020004000500" "0006000700080009")
PH_00 = bytes.fromhex("0002000300040005" "0006000700080009")
ZERO = bytes(16)
FF = b"\xff" * 16


def strset(strings):
    if not strings:
        return b"\x00\x00"
    return b"".join(s + b"\x00" for s in strings) + b"\x00"


def structure(typ, body, strings=(), handle=0x0100):
    return bytes([typ, 4 + len(body)]) + struct.pack("<H", handle) + body + strset(list(strings))


def type0(handle=0x0000):
    body = bytes([1, 2]) + b"\x00\xe0" + bytes([3, 0]) + b"\x00" * 8 + b"\x00" * 6
    return structure(0, body, [b"ACME BIOS", b"1.2.3", b"01/02/2024"], handle)


def type1_body(uuid, serial_idx, length=0x1B):
    full = bytes([1, 2, 3, serial_idx]) + uuid + bytes([6, 5, 6])
    assert len(full) == 23
    body_len = length - 4
    return full[:body_len] + b"\x00" * max(0, body_len - len(full))


def type1(uuid=UUID_A, serial_idx=0, strings=(), length=0x1B, handle=0x0100):
    return structure(1, type1_body(uuid, serial_idx, length), strings, handle)


def type2_body(serial_idx, length=0x0F):
    full = bytes([1, 2, 3, serial_idx, 5, 0x09, 6]) + b"\x03\x00" + bytes([0x0A, 0])
    assert len(full) == 11
    body_len = length - 4
    return full[:body_len] + b"\x00" * max(0, body_len - len(full))


def type2(serial_idx=0, strings=(), length=0x0F, handle=0x0200):
    return structure(2, type2_body(serial_idx, length), strings, handle)


def filler(typ, nbytes=10, strings=(), handle=0x0300):
    return structure(typ, bytes(range(1, nbytes + 1)), strings, handle)


END = structure(127, b"", [], 0x7F00)
S1 = [b"ACME Corp", b"Model X", b"1.0"]


def std(uuid=UUID_A, sidx=0, sstr=(), bidx=0, bstr=(), end=True):
    t = type0() + type1(uuid, sidx, list(S1) + list(sstr)) + type2(bidx, [b"ACME Board", b"B1", b"r2"] + list(bstr))
    return t + (END if end else b"")


def case(name, version, table, uuid, sserial, bserial, note=None, interp=None):
    c = {
        "name": name,
        "version": list(version),
        "table_hex": table.hex(),
        "expect": {"system_uuid": uuid, "system_serial": sserial, "board_serial": bserial},
    }
    if note:
        c["note"] = note
    if interp:
        c["interpretation"] = interp
    return c


def serial_case(name, raw, expect, board=False, interp=None, note=None):
    """A type-1 (or type-2 when board=True) serial string at index 4 / 4."""
    if board:
        t = type0() + type1(UUID_A, 0, list(S1)) + type2(4, [b"ACME Board", b"B1", b"r2", raw]) + END
        return case(name, (2, 4), t, U(UUID_A_RFC), M, expect, note, interp)
    t = type0() + type1(UUID_A, 4, list(S1) + [raw]) + END
    return case(name, (2, 4), t, U(UUID_A_RFC), expect, M, note, interp)


def build():
    cases = []
    add = cases.append

    # ---- byte order (tuple comparison, not minor only)
    for ver, rfc in (((2, 0), 1), ((2, 3), 1), ((2, 4), 1), ((2, 5), 1), ((2, 6), 0), ((2, 7), 0),
                     ((2, 10), 0), ((2, 255), 0), ((3, 0), 0), ((3, 2), 0), ((3, 5), 0)):
        exp = UUID_A_RFC if rfc else UUID_A_MIXED
        note = "(major, minor) compared as a tuple: minor %d alone is not the test" % ver[1] if ver[0] >= 3 else None
        add(case("uuid_a_v%d_%d" % ver, ver, std(UUID_A), U(exp), M, M, note))
    for ver, exp in (((2, 4), UUID_B_RFC), ((2, 6), UUID_B_MIXED)):
        add(case("uuid_b_v%d_%d" % ver, ver, std(UUID_B), U(exp), M, M))
    for ver, exp in (((2, 5), UUID_C_RFC), ((2, 6), UUID_C_MIXED)):
        add(case("uuid_c_v%d_%d" % ver, ver, std(UUID_C), U(exp), M, M, "boundary around 2.6"))

    # ---- placeholder UUIDs, both byte orders
    for label, raw in (("all_00", ZERO), ("all_ff", FF), ("seq_03000200", PH_03), ("seq_00020003", PH_00)):
        for ver in ((2, 4), (2, 6)):
            add(case("uuid_placeholder_%s_v%d_%d" % ((label,) + ver), ver, std(raw), P, M, M,
                     "the two sequence placeholders map onto each other when the byte order flips"
                     if label.startswith("seq") else None))

    # ---- near-miss UUIDs (must pass)
    nm = [
        ("last_byte_01", ZERO[:15] + b"\x01", "00000000-0000-0000-0000-000000000001", "00000000-0000-0000-0000-000000000001"),
        ("first_byte_01", b"\x01" + ZERO[1:], "01000000-0000-0000-0000-000000000000", "00000001-0000-0000-0000-000000000000"),
        ("ff_last_fe", FF[:15] + b"\xfe", "ffffffff-ffff-ffff-ffff-fffffffffffe", "ffffffff-ffff-ffff-ffff-fffffffffffe"),
        ("ff_first_fe", b"\xfe" + FF[1:], "feffffff-ffff-ffff-ffff-ffffffffffff", "fffffffe-ffff-ffff-ffff-ffffffffffff"),
        ("seq_03_last_08", PH_03[:15] + b"\x08", "03000200-0400-0500-0006-000700080008", "00020003-0004-0005-0006-000700080008"),
        ("seq_00_last_0a", PH_00[:15] + b"\x0a", "00020003-0004-0005-0006-00070008000a", "03000200-0400-0500-0006-00070008000a"),
        ("all_11", b"\x11" * 16, "11111111-1111-1111-1111-111111111111", "11111111-1111-1111-1111-111111111111"),
    ]
    for label, raw, rfc, mixed in nm:
        add(case("uuid_nearmiss_%s_v2_4" % label, (2, 4), std(raw), U(rfc), M, M,
                 "all_11 passes because hyphens break the one-repeated-character rule" if label == "all_11" else None,
                 ["I8"] if label == "all_11" else None))
        add(case("uuid_nearmiss_%s_v2_6" % label, (2, 6), std(raw), U(mixed), M, M, None,
                 ["I8"] if label == "all_11" else None))

    # ---- table shape: absent structures and ordering
    add(case("no_type1", (2, 4), type0() + type2(0, [b"a", b"b", b"c", b"BSN-1"]) + END, M, M, M))
    add(case("no_type1_no_type2", (2, 4), type0() + filler(4) + END, M, M, M))
    add(case("no_type2", (2, 4), type0() + type1(UUID_A, 4, S1 + [b"SYS-1"]) + END, U(UUID_A_RFC), U("SYS-1"), M))
    add(case("empty_table", (2, 4), b"", M, M, M))
    add(case("only_end_marker", (2, 4), END, M, M, M))
    add(case("no_end_marker_clean_end", (2, 4),
             type0() + type1(UUID_A, 4, S1 + [b"SYS-1"]) + type2(4, [b"a", b"b", b"c", b"BSN-1"]),
             U(UUID_A_RFC), U("SYS-1"), U("BSN-1"), "the end-of-table structure is optional"))
    add(case("type2_before_type1", (2, 4),
             type0() + type2(4, [b"a", b"b", b"c", b"BSN-1"]) + type1(UUID_A, 4, S1 + [b"SYS-1"]) + END,
             U(UUID_A_RFC), U("SYS-1"), U("BSN-1")))
    odd = b"".join(filler(t, 8 + t % 5, [b"s%d" % t] * (t % 4)) for t in (3, 4, 9, 11, 13, 38, 126, 128, 200, 255))
    add(case("unknown_types_skipped", (2, 4),
             type0() + odd + type1(UUID_A, 4, S1 + [b"SYS-1"]) + filler(11, 4, [b"oem1", b"oem2", b"oem3"])
             + type2(4, [b"a", b"b", b"c", b"BSN-1"]) + END,
             U(UUID_A_RFC), U("SYS-1"), U("BSN-1")))
    add(case("trailing_bytes_after_end_marker", (2, 4),
             type0() + type1(UUID_A, 4, S1 + [b"SYS-1"]) + END + type1(UUID_B, 4, S1 + [b"LATE"]) + b"\xde\xad",
             U(UUID_A_RFC), U("SYS-1"), M))
    add(case("type1_after_end_marker_unreachable", (2, 4),
             type0() + END + type1(UUID_A, 4, S1 + [b"SYS-1"]) + type2(4, [b"a", b"b", b"c", b"BSN-1"]),
             M, M, M, "the walk stops at type 127", ["I4"]))
    add(case("type2_after_end_marker_unreachable", (2, 4),
             type0() + type1(UUID_A, 4, S1 + [b"SYS-1"]) + END + type2(4, [b"a", b"b", b"c", b"BSN-1"]),
             U(UUID_A_RFC), U("SYS-1"), M, None, ["I4"]))

    # ---- multiple structures of one type: the first wins, no fall-through
    add(case("two_type1_first_wins", (2, 4),
             type0() + type1(UUID_A, 4, S1 + [b"FIRST"]) + type1(UUID_B, 4, S1 + [b"SECOND"]) + END,
             U(UUID_A_RFC), U("FIRST"), M))
    add(case("two_type1_first_placeholder_second_good", (2, 4),
             type0() + type1(ZERO, 4, S1 + [b"None"]) + type1(UUID_B, 4, S1 + [b"GOOD-SERIAL"]) + END,
             P, P, M, "no fall-through to a later type-1 structure", ["I5"]))
    add(case("two_type1_first_without_serial_second_good", (2, 4),
             type0() + type1(UUID_A, 0, S1) + type1(UUID_B, 4, S1 + [b"GOOD-SERIAL"]) + END,
             U(UUID_A_RFC), M, M, None, ["I5"]))
    add(case("two_type2_first_wins", (2, 4),
             type0() + type1(UUID_A, 0, S1) + type2(4, [b"a", b"b", b"c", b"B-FIRST"])
             + type2(4, [b"a", b"b", b"c", b"B-SECOND"]) + END,
             U(UUID_A_RFC), M, U("B-FIRST")))
    add(case("two_type2_first_placeholder_second_good", (2, 4),
             type0() + type1(UUID_A, 0, S1) + type2(4, [b"a", b"b", b"c", b"Base Board Serial Number"])
             + type2(4, [b"a", b"b", b"c", b"B-SECOND"]) + END,
             U(UUID_A_RFC), M, P, None, ["I5"]))

    # ---- type 1 formatted-area length boundaries
    sn = S1 + [b"SYS-LEN"]
    for length, uuid, ser, note in (
        (0x19, U(UUID_A_RFC), U("SYS-LEN"), "SMBIOS 2.1 to 2.3 length"),
        (0x18, U(UUID_A_RFC), U("SYS-LEN"), "UUID ends exactly at the last formatted byte"),
        (0x17, M, U("SYS-LEN"), "UUID one byte short"),
        (0x10, M, U("SYS-LEN"), None),
        (0x09, M, U("SYS-LEN"), None),
        (0x08, M, U("SYS-LEN"), "SMBIOS 2.0 length: serial index present, no UUID"),
        (0x07, M, M, "serial index byte outside the formatted area"),
        (0x04, M, M, "header only"),
        (0x30, U(UUID_A_RFC), U("SYS-LEN"), "formatted area longer than the defined fields"),
    ):
        add(case("type1_length_0x%02x" % length, (2, 4), type0() + type1(UUID_A, 4, sn, length) + END,
                 uuid, ser, M, note, ["I6"] if length < 0x19 else None))
    for length, ser in ((0x0F, U("BSN-LEN")), (0x08, U("BSN-LEN")), (0x07, M), (0x04, M), (0x20, U("BSN-LEN"))):
        add(case("type2_length_0x%02x" % length, (2, 4),
                 type0() + type1(UUID_A, 0, S1) + type2(4, [b"a", b"b", b"c", b"BSN-LEN"], length) + END,
                 U(UUID_A_RFC), M, ser, None, ["I6"] if length < 0x0F else None))

    # ---- malformed or truncated structures
    t1 = type1(UUID_A, 4, S1 + [b"SYS-1"])
    t2 = type2(4, [b"a", b"b", b"c", b"BSN-1"])
    for n in (1, 2, 3):
        add(case("table_shorter_than_header_%d" % n, (2, 4), t1[:n], M, M, M))
    add(case("truncated_header_only_declares_longer", (2, 4), t1[:4], M, M, M, None, ["I3"]))
    add(case("truncated_formatted_area_one_byte_short", (2, 4), t1[:0x1A], M, M, M,
             "the whole structure is invalid, including the UUID bytes that are present", ["I3"]))
    add(case("truncated_in_middle_of_uuid", (2, 4), type0() + t1[:0x10], M, M, M, None, ["I3"]))
    add(case("truncated_formatted_complete_no_string_set", (2, 4), type0() + t1[:0x1B], M, M, M,
             "formatted area complete, table ends before any string set", ["I3"]))
    add(case("truncated_string_set_single_nul", (2, 4), type0() + t1[:-1], M, M, M,
             "strings end with one NUL but the set has no terminating second NUL", ["I3"]))
    add(case("truncated_string_without_nul", (2, 4), type0() + t1[:-3], M, M, M, None, ["I3"]))
    add(case("string_set_ends_exactly_at_table_end", (2, 4), type0() + t1, U(UUID_A_RFC), U("SYS-1"), M))
    add(case("type2_truncated_after_good_type1", (2, 4), type0() + t1 + t2[:-4], U(UUID_A_RFC), U("SYS-1"), M, None, ["I3"]))
    add(case("other_structure_truncated_before_type2", (2, 4),
             type0() + t1 + filler(4, 0x2C, [b"CPU"])[:30], U(UUID_A_RFC), U("SYS-1"), M, None, ["I3"]))
    add(case("other_structure_declared_length_swallows_rest", (2, 4),
             type0() + bytes([4, 0xFF, 0, 3]) + t1 + t2, M, M, M,
             "a structure declares a formatted area that runs past the end of the table", ["I3"]))
    add(case("other_structure_truncated_at_end_no_type1", (2, 4), type0() + filler(4, 0x2C, [b"CPU"])[:30], M, M, M, None, ["I3"]))
    zero_len = bytes([1, 0, 0, 1]) + b"\x00" * 30
    add(case("zero_length_structure_stops_walk", (2, 4), type0() + zero_len + t2, M, M, M,
             "length 0 must stop the walk, not loop", ["I3"]))
    add(case("length_3_structure_stops_walk", (2, 4), type0() + bytes([1, 3, 0, 1]) + t2, M, M, M, None, ["I3"]))
    add(case("length_3_other_structure_stops_walk", (2, 4), type0() + bytes([4, 3, 0, 1, 0, 0]) + t1 + t2, M, M, M,
             None, ["I3"]))

    # ---- string index handling (type 1)
    five = [b"s1", b"s2", b"s3", b"s4", b"s5"]
    for idx, exp in ((0, M), (1, U("s1")), (4, U("s4")), (5, U("s5")), (6, M), (255, M)):
        t = type0() + type1(UUID_A, idx, five) + END
        add(case("system_serial_index_%d_of_5" % idx, (2, 4), t, U(UUID_A_RFC), exp, M, None, ["I6"] if exp == M else None))
    add(case("system_serial_index_1_in_empty_string_set", (2, 4), type0() + type1(UUID_A, 1, []) + END,
             U(UUID_A_RFC), M, M, "empty string set is two NULs", ["I6"]))
    add(case("system_serial_index_0_in_empty_string_set", (2, 4), type0() + type1(UUID_A, 0, []) + END,
             U(UUID_A_RFC), M, M))
    for idx, exp in ((0, M), (4, U("b4")), (5, M), (255, M)):
        t = type0() + type1(UUID_A, 0, S1) + type2(idx, [b"b1", b"b2", b"b3", b"b4"]) + END
        add(case("board_serial_index_%d_of_4" % idx, (2, 4), t, U(UUID_A_RFC), M, exp, None, ["I6"] if exp == M else None))
    add(case("system_and_board_indices_are_independent", (2, 4),
             type0() + type1(UUID_A, 2, [b"s1", b"SYS-2"]) + type2(1, [b"BRD-1", b"b2"]) + END,
             U(UUID_A_RFC), U("SYS-2"), U("BRD-1")))

    # ---- serial normalisation inside SMBIOS strings
    for name, raw, exp in (
        ("plain", b"SN12345", U("SN12345")),
        ("case_preserved", b"aBc-XyZ-9", U("aBc-XyZ-9")),
        ("trim_spaces", b"   SN 123  ", U("SN 123")),
        ("trim_vt_ff_tab_cr_lf", b"\x0b\x0c\tSN-W\r\n\x0b", U("SN-W")),
        ("inner_space_kept", b"AB CD 12", U("AB CD 12")),
        ("only_spaces", b"    ", M),
        ("only_whitespace_controls", b"\t\r\n\x0b\x0c ", M),
        ("inner_tab", b"AB\tCD", M),
        ("inner_vt", b"A\x0bB", M),
        ("inner_cr", b"A\rB", M),
        ("trailing_control_01", b"SN12\x01", M),
        ("leading_control_01", b"\x01SN12", M),
        ("inner_0x1f", b"A\x1fB", M),
        ("inner_del_7f", b"A\x7fB", M),
        ("non_ascii_utf8_inside", "caf\u00e9-1".encode("utf-8"), M),
        ("non_ascii_byte_80_inside", b"AB\x80CD", M),
        ("non_ascii_byte_ff_only", b"\xff", M),
        ("non_ascii_nbsp_both_ends_not_trimmed", b"\xc2\xa0SN1\xc2\xa0", M),
        ("non_ascii_ideographic_space_not_trimmed", "\u3000SN1".encode("utf-8"), M),
        ("non_ascii_nel_c285_not_trimmed", b"SN1\xc2\x85", M),
        ("len_64", b"X" * 63 + b"Y", U("X" * 63 + "Y")),
        ("punctuation", b"A-1_B.2/3:4=5", U("A-1_B.2/3:4=5")),
    ):
        add(serial_case("system_serial_" + name, raw, exp, interp=["I7"] if exp == M and name != "only_spaces" else None))
    for name, raw, exp in (
        ("plain", b"BSN-77", U("BSN-77")),
        ("trim", b"  BSN-77\t", U("BSN-77")),
        ("only_spaces", b"   ", M),
        ("inner_control", b"B\x02N", M),
    ):
        add(serial_case("board_serial_" + name, raw, exp, board=True))

    # ---- placeholder serials: every listed string, mixed case, both structures
    ph_strings = [b"None", b"NONE", b"none", b"Not Specified", b"NOT SPECIFIED", b"Not Settable", b"Not Applicable",
                  b"N/A", b"n/a", b"Default string", b"DEFAULT STRING", b"To Be Filled By O.E.M.",
                  b"to be filled by o.e.m.", b"System Serial Number", b"SYSTEM SERIAL NUMBER",
                  b"Chassis Serial Number", b"Base Board Serial Number", b"0", b"123456789", b"0123456789",
                  b"  None  ", b"\tTo Be Filled By O.E.M.\r\n"]
    for i, raw in enumerate(ph_strings):
        add(serial_case("system_serial_placeholder_%02d" % i, raw, P, note="serial bytes: %r" % raw.decode()))
    for i, raw in enumerate((b"Base Board Serial Number", b"To be filled by O.E.M.", b"Default string", b"None")):
        add(serial_case("board_serial_placeholder_%02d" % i, raw, P, board=True, note="serial bytes: %r" % raw.decode()))
    for raw, tag in ((b"0000000000", "zeros"), (b"FFFFFFFF", "ff"), (b"xxxxxxxx", "x"), (b"--------", "dash"),
                     (b"AA", "two_a"), (b"A", "single_a")):
        add(serial_case("system_serial_repeated_" + tag, raw, P, interp=["I8"] if tag == "single_a" else None,
                        note="a one-character value counts as one repeated character" if tag == "single_a" else None))
    for raw in (b"0000000001", b"1234567890", b"Default string.", b"to be filled by o.e.m", b"None1",
                b"ABABABAB", b"N/A-1", b"Not  Specified", b"NA", b"0123456780", b"12345678", b"abab", b"0101",
                b"aab", b"AAAAAAAb", b"000000000a", b"Chassis Serial Number 1", b"System Serial Number.",
                b"aAaA"):
        nm_i = len([c for c in cases if c["name"].startswith("system_serial_nearmiss_")])
        add(serial_case("system_serial_nearmiss_%02d" % nm_i, raw, U(raw.decode()),
                        interp=["I8"] if raw == b"aAaA" else ["I9"] if raw in (b"Default string.", b"to be filled by o.e.m") else None,
                        note="serial bytes: %r%s" % (raw.decode(), "; a two-character unit repeated is not one repeated character" if raw in (b"ABABABAB", b"abab", b"0101") else "")))

    # ---- system vs board combinations (the Windows smbios-serial fallback inputs)
    add(case("system_placeholder_board_good", (2, 4),
             type0() + type1(UUID_A, 4, S1 + [b"System Serial Number"]) + type2(4, [b"a", b"b", b"c", b"BSN-9"]) + END,
             U(UUID_A_RFC), P, U("BSN-9")))
    add(case("system_good_board_placeholder", (2, 4),
             type0() + type1(UUID_A, 4, S1 + [b"SYS-9"]) + type2(4, [b"a", b"b", b"c", b"Base Board Serial Number"]) + END,
             U(UUID_A_RFC), U("SYS-9"), P))
    add(case("system_missing_board_good", (2, 4),
             type0() + type1(UUID_A, 0, S1) + type2(4, [b"a", b"b", b"c", b"BSN-9"]) + END, U(UUID_A_RFC), M, U("BSN-9")))
    add(case("all_three_placeholders", (2, 6),
             type0() + type1(ZERO, 4, S1 + [b"Default string"]) + type2(4, [b"a", b"b", b"c", b"None"]) + END, P, P, P))
    add(case("realistic_vm_table", (2, 7),
             type0() + type1(UUID_A, 4, [b"VMware, Inc.", b"VMware Virtual Platform", b"None", b"VMware-4c 4c 45 44"])
             + filler(3, 18, [b"No Enclosure"]) + type2(0, [b"Intel Corporation", b"440BX Desktop Reference Platform", b"None"])
             + filler(4, 0x30, [b"CPU0"]) + END,
             U(UUID_A_MIXED), U("VMware-4c 4c 45 44"), M, "version 2.7: mixed-endian UUID"))
    return cases
