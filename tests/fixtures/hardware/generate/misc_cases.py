"""placeholders.json, normalise.json, hardware-fingerprint.json and metadata.json cases."""

import ref

U = lambda x: ("value", x)  # noqa: E731
M = ("reason", "missing")


# ------------------------------------------------------------------ placeholders

def placeholder_cases():
    out = []

    def add(name, value, is_ph, kind, note=None, interp=None):
        c = {"name": name, "kind": kind, "value": value, "expect": "placeholder" if is_ph else "ok"}
        if note:
            c["note"] = note
        if interp:
            c["interpretation"] = interp
        out.append(c)

    for i, u in enumerate(ref.PLACEHOLDER_UUIDS):
        add("uuid_listed_%d" % i, u, True, "uuid")
    for u in ("00000000-0000-0000-0000-000000000001", "10000000-0000-0000-0000-000000000000",
              "fffffffe-ffff-ffff-ffff-ffffffffffff", "ffffffff-ffff-ffff-ffff-fffffffffffe",
              "03000200-0400-0500-0006-000700080008", "13000200-0400-0500-0006-000700080009",
              "00020003-0004-0005-0006-00070008000a", "00020003-0004-0005-0006-000700080019",
              "03000200-0400-0500-0006-000700080009-", "4c4c4544-0042-3510-8039-b7c04f594d32"):
        add("uuid_nearmiss_" + u[:8] + "_" + u[-4:] + "_%d" % len(u), u, False, "uuid")
    add("uuid_all_1_passes", "11111111-1111-1111-1111-111111111111", False, "uuid",
        "hyphens break the one-repeated-character rule, and the UUID list names only 00 and ff", ["I8"])
    add("uuid_all_a_passes", "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", False, "uuid", None, ["I8"])

    for i, s in enumerate(ref.PLACEHOLDER_STRINGS):
        add("string_listed_%02d_lower" % i, s, True, "string")
        add("string_listed_%02d_upper" % i, ref.ascii_lower(s).upper(), True, "string",
            "same entry, upper case" if s.upper() != s else "no letters: same value")
    for i, s in enumerate(("None", "Not Specified", "Not Settable", "Not Applicable", "N/A", "Default String",
                           "To Be Filled By O.E.M.", "System Serial Number", "Chassis Serial Number",
                           "Base Board Serial Number")):
        add("string_listed_titlecase_%02d" % i, s, True, "string")
    for i, s in enumerate(("nOnE", "nOt SpEcIfIeD", "dEfAuLt StRiNg", "tO bE fIlLeD bY o.E.m.")):
        add("string_listed_mixedcase_%02d" % i, s, True, "string")

    for tag, s in (("zeros", "00000000"), ("ff_upper", "FFFFFFFF"), ("ff_lower", "ffffffff"), ("a", "aaaaaaaa"),
                   ("x_upper", "XXXXXXXX"), ("dash", "--------"), ("dot", "........"), ("star", "*****"),
                   ("two_a", "aa"), ("zeros_32", "0" * 32), ("f_32", "f" * 32), ("nines", "9999999999")):
        add("repeated_" + tag, s, True, "string")
    add("repeated_single_char_a", "A", True, "string", "a one-character value is one repeated character", ["I8"])
    add("repeated_single_char_dash", "-", True, "string", None, ["I8"])

    for i, s in enumerate(("0000000000000001", "00000000000000000000000000000001", "1000000000000000", "0000000000000010",
                           "fffffffffffffffe", "FFFFFFFFFFFFFFFE", "0000000a", "a0000000")):
        add("nearmiss_repeated_%02d" % i, s, False, "string")
    for i, s in enumerate(("Default string.", "Default String 1", "Default", "String", "To Be Filled By O.E.M",
                           "To Be Filled By O.E.M. 2", "To Be Filled By", "None1", "NoneNone", "No ne", "Non",
                           "Not Specified.", "Not  Specified", "Not Specifie", "NA", "N/A1", "N\\A", "n/a/",
                           "System Serial Number.", "System Serial", "Chassis Serial Number 1", "Base Board Serial",
                           "Base-Board-Serial-Number", "123456789a", "1234567890", "12345678", "012345678",
                           "0123456780", "01", "10", "0x0")):
        add("nearmiss_string_%02d" % i, s, False, "string", "serial bytes: %r" % s,
            ["I9"] if s in ("Default string.", "To Be Filled By O.E.M") else None)
    for i, s in enumerate(("ababab", "abab", "0101", "0101010101", "aab", "baa", "AAAAAAAb", "aAaA", "ABABABAB",
                           "123123123", "S3Z9NB0K123456", "52:54:00:12:34:56", "6a1b2c3d4e5f60718293a4b5c6d7e8f9")):
        add("nearmiss_unit_repeat_%02d" % i, s, False, "string",
            "a repeated unit of two or more characters is not one repeated character" if len(set(s)) == 2 else None,
            ["I8"] if s == "aAaA" else None)
    return out


# ------------------------------------------------------------------ normalise

def normalise_cases():
    out = []

    def add(name, kind, inp, expect, version=None, note=None, interp=None):
        c = {"name": name, "kind": kind}
        if version is not None:
            c["version"] = list(version)
        c["input"] = inp
        c["expect"] = {expect[0]: expect[1]}
        if note:
            c["note"] = note
        if interp:
            c["interpretation"] = interp
        out.append(c)

    # uuid-bytes: 32 hex chars, plus SMBIOS version
    a = "4c4c454400423510" "8039b7c04f594d32"
    for ver, exp in (((2, 0), "4c4c4544-0042-3510-8039-b7c04f594d32"), ((2, 5), "4c4c4544-0042-3510-8039-b7c04f594d32"),
                     ((2, 6), "44454c4c-4200-1035-8039-b7c04f594d32"), ((3, 0), "44454c4c-4200-1035-8039-b7c04f594d32"),
                     ((2, 10), "44454c4c-4200-1035-8039-b7c04f594d32")):
        add("uuid_bytes_v%d_%d" % ver, "uuid-bytes", a, U(exp), ver)
    add("uuid_bytes_swaps_only_first_three_fields_v2_6", "uuid-bytes", "00112233445566778899aabbccddeeff",
        U("33221100-5544-7766-8899-aabbccddeeff"), (2, 6))
    add("uuid_bytes_rfc_order_v2_4", "uuid-bytes", "00112233445566778899aabbccddeeff",
        U("00112233-4455-6677-8899-aabbccddeeff"), (2, 4))
    add("uuid_bytes_output_is_lowercase", "uuid-bytes", "abcdef0123456789abcdef0123456789",
        U("abcdef01-2345-6789-abcd-ef0123456789"), (2, 4), "input hex digits a-f stay lowercase on output")
    add("uuid_bytes_15_bytes", "uuid-bytes", "00112233445566778899aabbccddee", M, (2, 4), None, ["I10"])
    add("uuid_bytes_17_bytes", "uuid-bytes", "00112233445566778899aabbccddeeff00", M, (2, 4), None, ["I10"])

    # uuid-text (sysfs product_uuid, IOKit IOPlatformUUID)
    u = "9f1e3c5a-2b7d-4e8f-a6c1-0d2e4f6a8b1c"
    add("uuid_text_lowercase", "uuid-text", u, U(u))
    add("uuid_text_uppercase_iokit", "uuid-text", u.upper(), U(u))
    add("uuid_text_mixed_case", "uuid-text", "9F1e3C5a-2B7d-4E8f-A6c1-0D2e4F6a8B1c", U(u))
    add("uuid_text_trailing_newline_sysfs", "uuid-text", u.upper() + "\n", U(u))
    add("uuid_text_surrounding_whitespace", "uuid-text", " \t" + u + "\r\n", U(u))
    add("uuid_text_empty", "uuid-text", "", M, None, None, ["I10"])
    add("uuid_text_whitespace_only", "uuid-text", " \n", M, None, None, ["I10"])
    add("uuid_text_too_short", "uuid-text", u[:-1], M, None, None, ["I10"])
    add("uuid_text_non_hex", "uuid-text", u[:-1] + "g", M, None, None, ["I10"])
    add("uuid_text_group_sizes_wrong", "uuid-text", "9f1e3c5a2-b7d-4e8f-a6c1-0d2e4f6a8b1c", M, None, None, ["I10"])
    add("uuid_text_trailing_garbage", "uuid-text", u + "x", M, None, None, ["I10"])

    # serial
    add("serial_plain", "serial", "SN12345", U("SN12345"))
    add("serial_case_preserved", "serial", "aBc-XyZ-9", U("aBc-XyZ-9"))
    for tag, ch in (("space", " "), ("tab", "\t"), ("cr", "\r"), ("lf", "\n"), ("vt", "\x0b"), ("ff", "\x0c")):
        add("serial_trim_%s_both_ends" % tag, "serial", ch * 2 + "SN-7" + ch * 2, U("SN-7"))
    add("serial_trim_mixed_whitespace", "serial", " \t\r\n\x0b\x0cSN-7\x0c\x0b\n\r\t ", U("SN-7"))
    add("serial_inner_space_kept", "serial", "AB CD  12", U("AB CD  12"))
    add("serial_empty", "serial", "", M, None, None, ["I7"])
    add("serial_whitespace_only", "serial", " \t\r\n\x0b\x0c", M, None, None, ["I7"])
    for tag, ch in (("01", "\x01"), ("1f", "\x1f"), ("7f", "\x7f"), ("tab", "\t"), ("lf", "\n"), ("cr", "\r"),
                    ("vt", "\x0b"), ("ff", "\x0c"), ("esc", "\x1b")):
        add("serial_control_inside_%s" % tag, "serial", "AB" + ch + "CD", M, None, "embedded control character", ["I7"])
    add("serial_trailing_non_whitespace_control", "serial", "SN12\x01", M, None, None, ["I7"])
    add("serial_leading_non_whitespace_control", "serial", "\x01SN12", M, None, None, ["I7"])
    add("serial_leading_whitespace_then_control", "serial", " \x01SN12", M, None, None, ["I7"])
    add("serial_ata_pair_swapped_kept_as_returned", "serial", "3SZ9BN0K214365", U("3SZ9BN0K214365"), None,
        "label on the drive reads S3Z9NB0K123456; the system returned each byte pair swapped. Never un-swap.")
    add("serial_ata_pair_swapped_padded_kept", "serial", "  DW-CWC4N41325476  ", U("DW-CWC4N41325476"), None,
        "drive label WD-WCC4N1234567 with its pairs swapped; only the padding is trimmed")
    add("serial_ata_unswapped_form_is_also_kept", "serial", "S3Z9NB0K123456", U("S3Z9NB0K123456"), None,
        "the two forms of one drive are two different fingerprints by design (README risk table)")
    add("serial_punctuation", "serial", "A-1_B.2/3:4=5", U("A-1_B.2/3:4=5"))
    add("serial_digits_only_not_changed", "serial", "0012345", U("0012345"), None, "leading zeros are kept")

    # mac-text (sysfs address)
    add("mac_text_lowercase", "mac-text", "aa:bb:cc:dd:ee:ff", U("aa:bb:cc:dd:ee:ff"))
    add("mac_text_uppercase", "mac-text", "AA:BB:CC:DD:EE:FF", U("aa:bb:cc:dd:ee:ff"))
    add("mac_text_mixed_case", "mac-text", "Aa:bB:Cc:dD:Ee:fF", U("aa:bb:cc:dd:ee:ff"))
    add("mac_text_trailing_newline", "mac-text", "52:54:00:12:34:56\n", U("52:54:00:12:34:56"))
    add("mac_text_surrounding_whitespace", "mac-text", "  52:54:00:12:34:56 \r\n", U("52:54:00:12:34:56"))
    add("mac_text_empty", "mac-text", "", M, None, None, ["I11"])
    add("mac_text_five_groups", "mac-text", "aa:bb:cc:dd:ee", M, None, None, ["I11"])
    add("mac_text_seven_groups", "mac-text", "aa:bb:cc:dd:ee:ff:00", M, None, None, ["I11"])
    add("mac_text_non_hex", "mac-text", "aa:bb:cc:dd:ee:gg", M, None, None, ["I11"])
    add("mac_text_one_digit_group", "mac-text", "a:bb:cc:dd:ee:ff", M, None, None, ["I11"])
    add("mac_text_three_digit_group", "mac-text", "aaa:bb:cc:dd:ee:ff", M, None, None, ["I11"])
    add("mac_text_all_zero_is_normalised_not_judged", "mac-text", "00:00:00:00:00:00", U("00:00:00:00:00:00"), None,
        "the all-zero and broadcast exclusion is a selection rule of the readers, not of normalisation")

    # mac-bytes (Windows PhysicalAddress)
    add("mac_bytes_six", "mac-bytes", "aabbccddeeff", U("aa:bb:cc:dd:ee:ff"))
    add("mac_bytes_six_digits_padding", "mac-bytes", "00010203040a", U("00:01:02:03:04:0a"))
    add("mac_bytes_five", "mac-bytes", "aabbccddee", M, None, None, ["I11"])
    add("mac_bytes_seven", "mac-bytes", "aabbccddeeff00", M, None, None, ["I11"])
    add("mac_bytes_eight", "mac-bytes", "aabbccddeeff0011", M, None, "e.g. IEEE 1394 or IPoIB-sized addresses", ["I11"])
    add("mac_bytes_empty", "mac-bytes", "", M, None, "an adapter with an empty physical address", ["I11"])

    # machine-id (Linux files, Windows MachineGuid)
    mid = "6a1b2c3d4e5f60718293a4b5c6d7e8f9"
    add("machine_id_plain", "machine-id", mid, U(mid))
    add("machine_id_uppercase", "machine-id", mid.upper(), U(mid))
    add("machine_id_trailing_newline", "machine-id", mid + "\n", U(mid))
    add("machine_id_surrounding_whitespace", "machine-id", "\t " + mid.upper() + " \r\n", U(mid))
    add("machine_guid_uppercase_dashed", "machine-id", "0A1B2C3D-4E5F-6789-ABCD-0123456789AB",
        U("0a1b2c3d-4e5f-6789-abcd-0123456789ab"))
    add("machine_guid_lowercase_dashed", "machine-id", "0a1b2c3d-4e5f-6789-abcd-0123456789ab",
        U("0a1b2c3d-4e5f-6789-abcd-0123456789ab"))
    add("machine_id_empty", "machine-id", "", M, None, None, ["I7"])
    add("machine_id_newline_only", "machine-id", "\n", M, None, None, ["I7"])
    add("machine_id_control_inside", "machine-id", "6a1b\x012c3d", M, None, None, ["I7"])
    add("machine_id_not_validated_as_hex", "machine-id", "Not-A-Hex-Id", U("not-a-hex-id"), None,
        "only trimmed and lowercased; the format is not validated", ["I7"])
    add("machine_id_ascii_fold_capital_i", "machine-id", "6A1B-I9-TITLE", U("6a1b-i9-title"), None,
        "ASCII-only case folding: I becomes i, never the Turkish dotless i", ["I7"])

    # --- ASCII-only trimming and the 0x20-0x7E rule (everything below must be missing)
    for tag, text in (("nbsp_both_ends", "\u00a0SN1\u00a0"), ("nbsp_leading", "\u00a0SN1"), ("nbsp_trailing", "SN1\u00a0"),
                      ("ideographic_space", "\u3000SN1\u3000"), ("em_space", "\u2003SN1"), ("en_quad", "SN1\u2000"),
                      ("nel", "\u0085SN1"), ("line_separator", "SN1\u2028"), ("paragraph_separator", "SN1\u2029"),
                      ("zero_width_space", "SN\u200b1"), ("bom_leading", "\ufeffSN1"), ("inner_accent", "SN\u00e91"),
                      ("fullwidth_letters", "\uff33\uff2e1"), ("emoji", "SN\U0001f4be"), ("turkish_dotless_i", "SN\u0131"),
                      ("kelvin_sign", "SN\u212a"), ("long_s", "\u017fN1"), ("arabic_indic_digit", "SN\u06601")):
        add("serial_unicode_%s" % tag, "serial", text, M, None, "non-ASCII is never trimmed or folded; any such character is missing", ["I7"])
        add("machine_id_unicode_%s" % tag, "machine-id", text, M, None, None, ["I7"])
    add("uuid_text_arabic_indic_digits", "uuid-text", "\u0660\u0661\u0662\u0663\u0664\u0665\u0666\u0667-0042-3510-8039-b7c04f594d32", M,
        None, "Arabic-indic digits are not hex digits (a Unicode-aware digit check would accept them)", ["I10"])
    add("uuid_text_fullwidth_hex", "uuid-text", "\uff14c4c4544-0042-3510-8039-b7c04f594d32", M, None, None, ["I10"])
    add("uuid_text_nbsp_edges_not_trimmed", "uuid-text", "\u00a04c4c4544-0042-3510-8039-b7c04f594d32\u00a0", M, None, None, ["I10"])
    add("mac_text_fullwidth_hex", "mac-text", "\uff41a:bb:cc:dd:ee:ff", M, None, None, ["I11"])
    add("mac_text_arabic_indic_digit", "mac-text", "\u0660\u0661:bb:cc:dd:ee:ff", M, None, None, ["I11"])
    add("mac_text_nbsp_edges_not_trimmed", "mac-text", "\u00a0aa:bb:cc:dd:ee:ff", M, None, None, ["I11"])

    # --- byte-level inputs (hex): NUL, invalid UTF-8, high bytes
    def addb(name, kind, data, expect, note=None):
        c = {"name": name, "kind": kind, "input_hex": data.hex(), "expect": {expect[0]: expect[1]}, "interpretation": ["I7"]}
        if note:
            c["note"] = note
        out.append(c)

    for kind, ok_text, ok_val in (("serial-bytes", b"SN-Bytes-1", "SN-Bytes-1"),
                                  ("machine-id-bytes", b"6A1B2C3D4E5F6071", "6a1b2c3d4e5f6071")):
        k = kind.split("-")[0]
        addb(k + "_bytes_plain_ascii", kind, ok_text, U(ok_val))
        addb(k + "_bytes_trailing_nul", kind, ok_text + b"\x00", M, "a C-string reader would see the valid prefix")
        addb(k + "_bytes_inner_nul", kind, ok_text[:4] + b"\x00" + ok_text[4:], M)
        addb(k + "_bytes_leading_nul", kind, b"\x00" + ok_text, M)
        addb(k + "_bytes_only_nul", kind, b"\x00", M)
        addb(k + "_bytes_nul_after_whitespace", kind, ok_text + b" \x00", M)
        addb(k + "_bytes_invalid_utf8_ff", kind, ok_text + b"\xff", M)
        addb(k + "_bytes_invalid_utf8_truncated", kind, ok_text + b"\xc3", M)
        addb(k + "_bytes_invalid_utf8_overlong", kind, b"\xc0\xaf" + ok_text, M)
        addb(k + "_bytes_lone_continuation", kind, ok_text + b"\x80", M)
        addb(k + "_bytes_surrogate_encoding", kind, ok_text + b"\xed\xa0\x80", M)
        addb(k + "_bytes_valid_utf8_non_ascii", kind, ok_text + "\u00e9".encode("utf-8"), M)
        addb(k + "_bytes_nbsp_edges_not_trimmed", kind, b"\xc2\xa0" + ok_text + b"\xc2\xa0", M)
        addb(k + "_bytes_utf8_bom", kind, b"\xef\xbb\xbf" + ok_text, M)
        addb(k + "_bytes_latin1_nbsp_0xa0", kind, b"\xa0" + ok_text, M, "a single 0xA0 byte is not whitespace either")
        addb(k + "_bytes_del_0x7f", kind, ok_text + b"\x7f", M)
        addb(k + "_bytes_whitespace_trimmed_ascii_only", kind, b" \t\r\n\x0b\x0c" + ok_text + b"\x0c\x0b\n\r\t ", U(ok_val))
        addb(k + "_bytes_0x1f_not_whitespace", kind, ok_text + b"\x1f", M)
        addb(k + "_bytes_0x1c_not_whitespace", kind, ok_text + b"\x1c", M)
    return out


# ------------------------------------------------------------------ hardware-fingerprint

NS_A = "3f2b8c1e-9d4a-4e6f-a1b2-c3d4e5f60718"
NS_B = "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11"
NS_C = "018f3c2e-7b1a-7c3d-8e4f-5a6b7c8d9e0f"
NS_ALL_ONE = "11111111-1111-1111-1111-111111111111"

HW_SAMPLES = [
    ("smbios-system-uuid", "4c4c4544-0042-3510-8039-b7c04f594d32"),
    ("smbios-system-uuid", "44454c4c-4200-1035-8039-b7c04f594d32"),
    ("smbios-system-uuid", "efbeadde-feca-beba-0123-456789abcdef"),
    ("smbios-serial", "SN-12345"),
    ("smbios-serial", "ABC123XYZ"),
    ("smbios-serial", "abc123xyz"),
    ("smbios-serial", "AB CD 12"),
    ("smbios-serial", "SN=1=2"),
    ("smbios-serial", "X" * 63 + "Y"),
    ("platform-uuid", "9f1e3c5a-2b7d-4e8f-a6c1-0d2e4f6a8b1c"),
    ("platform-uuid", "4c4c4544-0042-3510-8039-b7c04f594d32"),
    ("boot-disk-serial", "S3Z9NB0K123456"),
    ("boot-disk-serial", "3SZ9BN0K214365"),
    ("boot-disk-serial", "VB12-abc"),
    ("boot-disk-serial", "S4EVNX0M000001"),
    ("boot-disk-serial", "0000000000000001"),
    ("permanent-mac", "52:54:00:12:34:56"),
    ("permanent-mac", "aa:bb:cc:dd:ee:ff"),
    ("os-machine-id", "6a1b2c3d4e5f60718293a4b5c6d7e8f9"),
    ("os-machine-id", "0a1b2c3d-4e5f-6789-abcd-0123456789ab"),
]


def hw_vectors():
    out = []

    def add(name, ns, source, value, note=None):
        out.append({
            "name": name,
            "namespace": ns,
            "source": source,
            "strength": ref.SOURCES[source],
            "value": value,
            "canonical": ref.hw_canonical(ns, source, value),
            "fingerprint": ref.hw_fingerprint(ns, source, value),
            **({"note": note} if note else {}),
        })

    for i, (src, val) in enumerate(HW_SAMPLES):
        add("%02d_%s" % (i, src), NS_A, src, val)
    for i, (src, val) in enumerate(HW_SAMPLES[::4]):
        add("other_namespace_b_%d_%s" % (i, src), NS_B, src, val, "same machine value, other account: a different fingerprint")
        add("other_namespace_c_%d_%s" % (i, src), NS_C, src, val)
    add("namespace_shape_only_all_ones", NS_ALL_ONE, "boot-disk-serial", "S3Z9NB0K123456",
        "any lowercase 8-4-4-4-12 hex string is accepted; no version or variant check", )
    add("same_value_other_source_label", NS_A, "os-machine-id", "S3Z9NB0K123456",
        "same value as 11_boot-disk-serial, other source label: a different fingerprint")
    return out


def invalid_namespaces():
    cases = [
        ("slug", "acme-corp"),
        ("slug_lowercase_word", "acme"),
        ("empty", ""),
        ("uppercase_uuid", NS_A.upper()),
        ("mixed_case_uuid", NS_A[:8].upper() + NS_A[8:]),
        ("one_uppercase_digit", NS_A[:-1] + "A"),
        ("no_hyphens", NS_A.replace("-", "")),
        ("braces", "{" + NS_A + "}"),
        ("urn_prefix", "urn:uuid:" + NS_A),
        ("leading_space", " " + NS_A),
        ("trailing_space", NS_A + " "),
        ("trailing_newline", NS_A + "\n"),
        ("too_short", NS_A[:-1]),
        ("too_long", NS_A + "0"),
        ("non_hex_digit", NS_A[:-1] + "g"),
        ("wrong_group_sizes", "3f2b8c1e9-d4a-4e6f-a1b2-c3d4e5f60718"),
        ("underscores", NS_A.replace("-", "_")),
        ("nil_like_text", "none"),
        ("numeric", "12345"),
        ("hyphens_only", "----"),
        ("fullwidth_digit", "\uff13" + NS_A[1:]),
        ("arabic_indic_digit", "\u0660" + NS_A[1:]),
        ("fullwidth_hyphen", NS_A.replace("-", "\uff0d")),
        ("nbsp_suffix", NS_A + "\u00a0"),
        ("uppercase_all_hex_letters", "ABCDEF01-2345-6789-ABCD-EF0123456789"),
    ]
    out = []
    for name, ns in cases:
        out.append({"name": name, "namespace": ns, "source": "boot-disk-serial", "value": "S3Z9NB0K123456",
                    "expect": "invalid-namespace"})
    return out


# ------------------------------------------------------------------ metadata

def metadata_cases():
    out = []

    def add(name, inp, caller, expect, note=None):
        c = {"name": name, "input": inp, "caller_metadata": caller}
        c["expect"] = {"metadata": expect[1]} if expect[0] == "metadata" else {"error": expect[1]}
        if note:
            c["note"] = note
        out.append(c)

    def det(source):
        return {"kind": "detected", "source": source, "strength": ref.SOURCES[source]}

    def custom(v="my-host-1"):
        return {"kind": "custom", "value": v}

    def run(inp, caller):
        return ref.activation_metadata(inp["kind"], inp.get("source"), inp.get("strength"), caller)

    for src in ref.SOURCES:
        add("detected_%s_no_caller_metadata" % src, det(src), None, run(det(src), None))
    add("detected_empty_object", det("boot-disk-serial"), {}, run(det("boot-disk-serial"), {}), "{} and null (none given) give the same result")
    rich = {"app": "acme-editor", "version": 3, "beta": True, "ratio": 1.5, "none": None, "tags": ["a", "b"],
            "nested": {"deep": {"x": [1, 2, {"y": "z"}]}}, "unicode": "café ☃", "empty": {}}
    add("detected_other_keys_pass_through_unchanged", det("permanent-mac"), rich, run(det("permanent-mac"), rich))
    add("custom_no_caller_metadata", custom(), None, run(custom(), None),
        "the custom string itself is never copied into metadata")
    add("custom_empty_object", custom(), {}, run(custom(), {}))
    add("custom_other_keys_pass_through_unchanged", custom("host-9"), rich, run(custom("host-9"), rich))
    add("custom_value_with_spaces_not_leaked", custom("  Some Value  "), {"k": "v"}, run(custom("  Some Value  "), {"k": "v"}))

    for tag, val in (("object", {"scheme": "evil"}), ("string", "x"), ("null", None), ("empty_object", {}), ("number", 7),
                     ("true", True), ("array", [1])):
        for kind, inp in (("detected", det("boot-disk-serial")), ("custom", custom())):
            add("collision_%s_%s_value" % (kind, tag), inp, {"app": "x", "fingerprint": val}, run(inp, {"app": "x", "fingerprint": val}),
                "any value under the reserved key refuses, null included; the SDK never overwrites or drops it")
    only = {"fingerprint": {"scheme": "tamga-hw-v1", "source": "boot-disk-serial", "strength": "hardware"}}
    add("collision_caller_copies_our_own_shape", det("boot-disk-serial"), only, run(det("boot-disk-serial"), only),
        "even an identical value is refused: the key is reserved")

    for ki, key in enumerate(("Fingerprint", "FINGERPRINT", "fingerprints", "fingerprint ", " fingerprint", "finger_print", "fingerprint.scheme",
                "fingerprint_source", "x-fingerprint")):
        caller = {key: "v", "other": 1}
        add("nearmiss_key_%02d" % ki, det("os-machine-id"), caller,
            run(det("os-machine-id"), caller), "key %r: only the exact top-level key `fingerprint` is reserved" % key)
    nested = {"outer": {"fingerprint": "inner"}, "list": [{"fingerprint": 1}]}
    add("nested_fingerprint_key_is_fine", det("smbios-serial"), nested, run(det("smbios-serial"), nested),
        "the reservation applies to the top level only")
    return out
