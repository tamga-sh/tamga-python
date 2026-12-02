"""windows-buffers.json: parsers over the byte buffers the Windows APIs return, plus adapter selection."""

import struct

U = lambda x: ("value", x)  # noqa: E731
M = ("reason", "missing")
P = ("reason", "placeholder")

HDR = 36


def descriptor(serial=b"", *, offset=None, lead=b"", terminate=True, total_pad=0):
    """STORAGE_DEVICE_DESCRIPTOR: 36-byte header, then strings. Fields at: Version 0, Size 4, DeviceType 8,
    VendorIdOffset 12, ProductIdOffset 16, ProductRevisionOffset 20, SerialNumberOffset 24, BusType 28,
    RawPropertiesLength 32."""
    vendor, product, rev = b"ACME\x00", b"Disk-X\x00", b"1.0\x00"
    body = vendor + product + rev + lead
    serial_off = HDR + len(body)
    body += serial + (b"\x00" if terminate else b"") + b"\x00" * total_pad
    off = serial_off if offset is None else offset
    head = struct.pack("<IIBBBBIIIIII", HDR, HDR + len(body), 0, 0, 0, 0, HDR, HDR + 5, HDR + 12, off, 11, 0)
    assert len(head) == HDR
    return head + body


def extents(entries, count=None, pad=0):
    """VOLUME_DISK_EXTENTS: u32 count, 4 bytes padding, then DISK_EXTENT {u32 DiskNumber, 4 pad, i64 start, i64 len}."""
    n = len(entries) if count is None else count
    out = struct.pack("<II", n, 0)
    for num, start, length in entries:
        out += struct.pack("<IIqq", num, 0, start, length)
    return out + b"\x00" * pad


def serial_cases():
    out = []

    def add(name, buf, expect, note=None, interp=None):
        c = {"name": name, "buffer_hex": buf.hex(), "expect": {expect[0]: expect[1]}}
        if note:
            c["note"] = note
        if interp:
            c["interpretation"] = interp
        out.append(c)

    add("serial_plain", descriptor(b"WD-WX12345678"), U("WD-WX12345678"))
    add("serial_ata_left_padded_trimmed", descriptor(b"    WD-WX12345678  "), U("WD-WX12345678"))
    add("serial_case_preserved", descriptor(b"aBc123"), U("aBc123"))
    add("serial_pair_swapped_kept_as_returned", descriptor(b"3SZ9BN0K214365"), U("3SZ9BN0K214365"),
        "never un-swapped")
    add("serial_offset_zero_is_missing", descriptor(b"WD-WX12345678", offset=0), M,
        "offset 0 means no serial; reading at byte 0 would yield the header byte '$' (Version = 36)", ["I25"])
    add("serial_offset_inside_header_is_missing", descriptor(b"WD-WX12345678", offset=8), M, None, ["I25"])
    add("serial_offset_inside_header_35", descriptor(b"WD-WX12345678", offset=35), M, None, ["I25"])
    add("serial_offset_exactly_header_size_ok", struct.pack("<IIBBBBIIIIII", HDR, HDR + 14, 0, 0, 0, 0, 0, 0, 0, HDR, 11, 0)
        + b"WD-WX12345678\x00", U("WD-WX12345678"), "serial is the first thing after the header", ["I25"])
    d = descriptor(b"WD-WX12345678")
    add("serial_offset_equal_to_buffer_length_is_missing", descriptor(b"WD-WX12345678", offset=len(d)), M, None, ["I25"])
    add("serial_offset_past_buffer_is_missing", descriptor(b"WD-WX12345678", offset=len(d) + 100), M, None, ["I25"])
    add("serial_offset_0xffffffff_is_missing", descriptor(b"WD-WX12345678", offset=0xFFFFFFFF), M, None, ["I25"])
    add("serial_offset_0x80000000_is_missing", descriptor(b"WD-WX12345678", offset=0x80000000), M,
        "a signed 32-bit reader sees a negative offset", ["I25"])
    add("serial_unterminated_at_buffer_end_is_missing", descriptor(b"WD-WX12345678", terminate=False), M,
        "no NUL before the end of the buffer", ["I25"])
    add("serial_single_char_is_placeholder", descriptor(b"X"), P, "single character is a placeholder (I8)", ["I8"])
    add("serial_empty_string", descriptor(b""), M)
    add("serial_spaces_only", descriptor(b"     "), M)
    add("serial_placeholder_none", descriptor(b"None"), P)
    add("serial_placeholder_repeated", descriptor(b"0000000000"), P)
    add("serial_control_char_inside", descriptor(b"AB\x01CD"), M, None, ["I7"])
    add("serial_non_ascii_inside", descriptor(b"AB\xc3\xa9CD"), M, None, ["I7"])
    add("serial_high_byte_only", descriptor(b"\xff\xfe"), M, None, ["I7"])
    add("serial_nbsp_edges_not_trimmed", descriptor(b"\xc2\xa0WD-1\xc2\xa0"), M, None, ["I7"])
    add("serial_trailing_garbage_after_nul_ignored", descriptor(b"WD-OK-1", total_pad=0) + b"\xffgarbage\x00", U("WD-OK-1"))
    add("serial_after_other_strings", descriptor(b"WD-LATE-1", lead=b"padding-string\x00"), U("WD-LATE-1"))
    add("buffer_shorter_than_header_0", b"", M, None, ["I25"])
    add("buffer_shorter_than_header_35", d[:35], M, None, ["I25"])
    add("buffer_exactly_header", d[:HDR], M, None, ["I25"])
    return out


def extent_cases():
    out = []

    def add(name, buf, expect, note=None, interp=None):
        c = {"name": name, "buffer_hex": buf.hex(), "expect": {"disk_number": expect} if isinstance(expect, int) else {"reason": expect[1]}}
        if note:
            c["note"] = note
        if interp:
            c["interpretation"] = interp
        out.append(c)

    e = lambda n: (n, 1048576, 10737418240)  # noqa: E731
    add("single_extent", extents([e(0)]), 0)
    add("single_extent_disk_3", extents([e(3)]), 3)
    add("lowest_first", extents([e(1), e(2), e(5)]), 1)
    add("lowest_last", extents([e(5), e(2), e(1)]), 1)
    add("lowest_in_the_middle", extents([e(7), e(2), e(9)]), 2)
    add("duplicate_disk_numbers", extents([e(4), e(4), e(6)]), 4)
    add("lowest_is_zero", extents([e(2), e(0), e(1)]), 0)
    add("unsigned_compare_0x80000000_vs_1", extents([e(0x80000000), e(1)]), 1,
        "a signed 32-bit compare would pick 0x80000000 (negative)")
    add("unsigned_compare_0xffffffff_vs_0", extents([e(0xFFFFFFFF), e(0)]), 0)
    add("only_huge_disk_number", extents([e(0xFFFFFFFE)]), 0xFFFFFFFE)
    add("count_zero", extents([]), M, None, ["I25"])
    add("count_zero_with_trailing_extent", extents([e(1)], count=0), M, None, ["I25"])
    add("count_larger_than_buffer", extents([e(1)], count=2), M, "buffer holds one extent, header claims two", ["I25"])
    add("count_huge", extents([e(1)], count=0xFFFFFFFF), M, None, ["I25"])
    add("count_overflows_u32_arithmetic", extents([e(1)], count=0x0AAAAAAB), M,
        "24 * 0x0AAAAAAB wraps to 8 in 32-bit arithmetic: a wrapped bound check would accept it", ["I25"])
    add("count_overflows_u32_arithmetic_variant", extents([e(1)], count=0x15555556), M,
        "24 * 0x15555556 wraps to 16 in 32-bit arithmetic", ["I25"])
    add("buffer_shorter_than_header_0", b"", M, None, ["I25"])
    add("buffer_shorter_than_header_7", extents([e(1)])[:7], M, None, ["I25"])
    add("buffer_truncated_inside_extent", extents([e(1)])[:8 + 20], M, "count 1, buffer ends before the extent is complete", ["I25"])
    add("two_extents_second_truncated", extents([e(1), e(0)])[:8 + 24 + 10], M, None, ["I25"])
    add("extra_trailing_bytes_ignored", extents([e(5), e(3)], pad=40), 3)
    add("first_extent_only_when_count_is_one", extents([e(5), e(3)], count=1), 5,
        "bytes after the counted extents are ignored", ["I25"])
    return out


def adapter_cases():
    out = []

    def a(name, if_type, addr, idx=1):
        return {"adapter_name": name, "if_type": if_type, "if_index": idx, "physical_address_hex": addr}

    def add(name, adapters, expect, note=None, interp=None):
        c = {"name": name, "adapters": adapters, "expect": {expect[0]: expect[1]}}
        if note:
            c["note"] = note
        if interp:
            c["interpretation"] = interp
        out.append(c)

    g = lambda c: "{%s0000-0000-4000-8000-000000000000}" % (c * 8)  # noqa: E731
    add("single_ethernet", [a(g("a"), 6, "525400123456")], U("52:54:00:12:34:56"))
    add("single_wifi", [a(g("a"), 71, "3c970eaabbcc")], U("3c:97:0e:aa:bb:cc"))
    add("high_nibbles_lowercase_output", [a(g("a"), 6, "aabbccddeeff")], U("aa:bb:cc:dd:ee:ff"))
    add("no_adapters", [], M)
    for t, label in ((24, "software_loopback"), (131, "tunnel"), (23, "ppp"), (53, "prop_virtual"), (1, "other"),
                     (0, "zero"), (62, "fast_ethernet_other_number"), (144, "ieee1394"), (237, "other_237")):
        add("type_%d_%s_excluded" % (t, label), [a(g("a"), t, "525400123456")], M, "only IfType 6 and 71 are kept", ["I25"])
    add("excluded_types_skipped_next_used", [a(g("a"), 24, "525400000001"), a(g("b"), 131, "525400000002"),
                                              a(g("c"), 6, "525400000003")], U("52:54:00:00:00:03"))
    add("empty_physical_address_skipped", [a(g("a"), 6, ""), a(g("b"), 6, "525400000004")], U("52:54:00:00:00:04"))
    add("all_zero_skipped", [a(g("a"), 6, "000000000000"), a(g("b"), 6, "525400000005")], U("52:54:00:00:00:05"),
        "the Linux zero/broadcast exclusion applies on Windows too", ["I25"])
    add("broadcast_skipped", [a(g("a"), 6, "ffffffffffff"), a(g("b"), 6, "525400000006")], U("52:54:00:00:00:06"), None, ["I25"])
    add("zero_only_is_missing", [a(g("a"), 6, "000000000000")], M)
    add("broadcast_only_is_missing", [a(g("a"), 71, "ffffffffffff")], M)
    add("eight_byte_address_skipped", [a(g("a"), 6, "525400123456abcd"), a(g("b"), 6, "525400000007")],
        U("52:54:00:00:00:07"), "only six-byte addresses are eligible", ["I25"])
    add("five_byte_address_skipped", [a(g("a"), 6, "5254001234"), a(g("b"), 6, "525400000008")], U("52:54:00:00:00:08"), None, ["I25"])
    add("seven_byte_address_skipped", [a(g("a"), 6, "525400123456ab")], M, None, ["I25"])
    add("sorted_by_name_not_input_order", [a(g("b"), 6, "525400000010"), a(g("a"), 6, "525400000011")], U("52:54:00:00:00:11"))
    add("sorted_by_name_not_if_index", [a(g("a"), 6, "525400000020", idx=9), a(g("b"), 6, "525400000021", idx=1)],
        U("52:54:00:00:00:20"), "IfIndex is not stable across reboots and must not be the key")
    add("sorted_bytewise_uppercase_before_lowercase", [a("{aaaaaaaa-0000-0000-0000-000000000000}", 6, "525400000030"),
                                                       a("{BBBBBBBB-0000-0000-0000-000000000000}", 6, "525400000031")],
        U("52:54:00:00:00:31"), "'B' (0x42) < 'a' (0x61); a case-insensitive sort would pick the first")
    add("sorted_bytewise_digits_before_letters", [a("{A0000000-0000-0000-0000-000000000000}", 6, "525400000040"),
                                                  a("{90000000-0000-0000-0000-000000000000}", 6, "525400000041")],
        U("52:54:00:00:00:41"))
    add("sorted_bytewise_brace_vs_no_brace", [a("{00000000-0000-0000-0000-000000000000}", 6, "525400000050"),
                                              a("00000000-0000-0000-0000-000000000000", 6, "525400000051")],
        U("52:54:00:00:00:51"), "'{' (0x7B) sorts after '0' (0x30) bytewise, so the unbraced name sorts first")
    add("sort_applies_after_filtering", [a("{00000000-0000-0000-0000-000000000000}", 24, "525400000060"),
                                         a("{10000000-0000-0000-0000-000000000000}", 6, "000000000000"),
                                         a("{20000000-0000-0000-0000-000000000000}", 6, "525400000062")],
        U("52:54:00:00:00:62"), "the first name sorts first but is not eligible; the second is zero")
    add("virtual_ethernet_can_be_selected", [a("{00000000-1111-2222-3333-444444444444}", 6, "00155d010203")],
        U("00:15:5d:01:02:03"), "Hyper-V/VMware/TAP adapters report IfType 6 and are not excluded (hardware-weak by design)", ["I25"])
    add("wifi_and_ethernet_sorted_by_name", [a(g("c"), 71, "525400000070"), a(g("b"), 6, "525400000071")], U("52:54:00:00:00:71"))
    return out
