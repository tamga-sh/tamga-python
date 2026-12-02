# tamga-hw-v1 shared vectors (milestone M0)

Normative contract: `../README.md` section 3 (read it first). These vectors turn that contract into
data. They are produced by `generate/` (a short, standard-library-only Python program with **no SDK
code**), never by an SDK under test. Every SDK copies this folder into its fixtures and must
**iterate the files**, never name cases inline, so a case added here is picked up by every SDK.

```text
vectors/
  README.md                    this file
  smbios.json                  SMBIOS structure walk (table only) -> system UUID, system serial, board serial
  smbios-raw.json              the same through the 8-byte RawSMBIOSData header and its Length bound
  linux-udev.json              udev data text (or bytes) -> disk serial or reason
  linux-tree/*.json            fake sysfs/proc/run/etc trees (manifests) -> per-source results, detect() outcomes
  detector.json                Detector over mocked readers per platform: order, pins, opt-in, validation
  windows-buffers.json         STORAGE_DEVICE_DESCRIPTOR, VOLUME_DISK_EXTENTS, adapter selection
  placeholders.json            is_placeholder() verdicts
  normalise.json               raw value -> normalised value (UUID, serial, MAC, machine-id; text and bytes)
  hardware-fingerprint.json    (namespace, source, value) -> canonical string -> hex; invalid namespaces
  metadata.json                detected/custom input + caller metadata -> activation metadata
  MANIFEST.sha256              sha256 of every file here (shasum -a 256 format, paths relative to this folder)
  generate/                    generator, reference model, validator (stdlib only)
```

## Running the generator and the checks

```sh
cd vectors/generate
python3 generate.py                 # rewrites every file; self-checks; validates
python3 validate.py ..              # schema + consistency check of the files on disk
python3 validate.py .. --fixture <an SDK's fingerprint.json>   # also re-runs the v1 self-check
```

- `generate.py` first reproduces **every vector and every rejection** of the existing v1
  `fingerprint.json` (found in `tamga-rust/tests/fixtures/fingerprint/`, or passed with
  `--fixture`) with its own compute implementation, and stops if one differs. Only then does it
  write files.
- Output is deterministic: two runs give byte-identical files (`shasum -a 256` them to confirm).
  `generate.py` also rewrites `MANIFEST.sha256` last; `cd vectors && shasum -a 256 -c MANIFEST.sha256`
  verifies a copy. A `FROZEN` file, if present, is created by the orchestrator, never by the generator.
- `validate.py` checks required fields, hex lengths, UUID/MAC shapes, case-insensitive name
  duplicates, that every `reason` is one of the five contract reasons, that every source label and
  strength is a contract value, that no string contains U+0000, that every `interpretation` id used
  by a case is defined below, and then **recomputes every expectation** with `generate/ref.py` and
  compares it with the file.
- `generate/ref.py` is the reference model (walker, normalisers, readers over a materialised tree).
  Case files state their expectations by hand; `ref.py` is a second, independently written derivation.
  Expected hashes come only from `ref.py` (checked against `shasum -a 256` for a sample).
- Python 3.9+ standard library. Run it normally (not with `python3 -I`, which hides the sibling modules).

## Conventions shared by all files

- Every file is a JSON object with a `_spec` string (human description) and its case list.
- `name` is unique within a file, case-insensitively. Optional `note` is free text. Optional
  `interpretation` is a list of ids from "Interpretation choices": the case pins a point on which
  the contract is silent or ambiguous and the contract maintainer may need to confirm or flip it.
- A result is `{"value": "<string>"}` or `{"reason": "<reason>"}`. Reasons are the contract's five wire
  strings: `not-on-this-platform`, `permission-denied`, `missing`, `placeholder`, `io-error`.
  Parsers and file readers produce `missing`, `placeholder` and (the 32-step bound) `io-error`; mocked
  readers in `detector.json` also return `permission-denied`, `io-error` and `not-on-this-platform`.
  Real `EACCES` and I/O failures cannot be materialised portably (tests may run as root); each SDK
  tests them with its own injection. **`ENOENT` (a file or object that does not exist) is `missing`.**
- Source labels and strengths are the contract's (section 3.1): `smbios-system-uuid`, `smbios-serial`,
  `platform-uuid`, `boot-disk-serial` (all `hardware`), `permanent-mac` (`hardware-weak`),
  `os-machine-id` (`os-install`).
- No JSON string in any file contains U+0000 (C implementations cannot hold it). Bytes that are not
  valid text (NUL, invalid UTF-8) are carried as lowercase hex in `*_hex` fields (`text_hex`,
  `input_hex`, `files_hex`, `raw_hex`, `buffer_hex`); a JSON string with non-ASCII characters is taken
  as its UTF-8 bytes. A value is judged **byte by byte** (I7).
- The pipeline for a text value is **normalise, then placeholder gate**:
  `usable(x) = normalise(x)`, and if that is a value that `is_placeholder`, the result is `placeholder`.
  `smbios.json`, `linux-udev.json` and `linux-tree` expectations are the output of the whole pipeline;
  `normalise.json` stops before the gate; `placeholders.json` tests only the gate.

## Contract rules the vectors encode

The rules are written out in `../README.md` section 3 (frozen as `tamga-hw-v1` once `FROZEN` exists):
3.2 order and pins, 3.3 reading rules (including the ordered fallback and the failure mapping), 3.4
ASCII-only normalisation, 3.5 placeholders, 3.6 the canonical string, 3.7 namespace, 3.8 errors, 3.9
metadata. The vectors do not restate them; where this README says "(I<n>)" the matching contract text
is cited in the list at the end.

## smbios.json

```json
{ "name": "...", "version": [2, 6], "table_hex": "<lowercase hex>",
  "expect": { "system_uuid": {"value": "..."} | {"reason": "missing|placeholder"},
              "system_serial": {...}, "board_serial": {...} },
  "note": "...", "interpretation": ["I3"] }
```

- `table_hex` is the SMBIOS **structure table only**: it excludes the `RawSMBIOSData` header that
  `GetSystemFirmwareTable` prepends. `version` is that header's `SMBIOSMajorVersion`, `SMBIOSMinorVersion`.
  The header, the `Length` bound and the version byte positions are in `smbios-raw.json` (I1, I23).
- The function under test takes `(version, table bytes)` and returns the three results (full pipeline:
  walk, normalise, placeholder gate). Only `missing` and `placeholder` occur.
- `system_uuid` is lowercase `8-4-4-4-12`. The Windows `smbios-serial` choice "system serial, then
  baseboard serial" is a Detector rule applied on top of these three results; it is not pinned in this file but in `detector.json`
(Windows cases, reader keys `smbios-system-serial` and `smbios-board-serial`).
- The walk (I3-I6): structures are `type, length, handle(2)`, a formatted area of `length` bytes (header
  included), then a string set ended by a double NUL (an empty set is two NULs). Type 1: UUID at `0x08`
  (needs `length >= 0x18`), serial string index at `0x07` (needs `length >= 0x08`). Type 2: serial string
  index at `0x07` (needs `length >= 0x08`). String index 0 or past the last string is `missing`. The first
  type-1 and the first type-2 structure are used, with no fall-through to later ones. The walk stops at
  type 127, at a structure with `length < 4`, at a formatted area that runs past the table end, and at a
  string set with no terminating double NUL inside the table; a stopped walk leaves every field not yet found `missing`.

## smbios-raw.json

```json
{ "name": "...", "raw_hex": "<whole RawSMBIOSData buffer>", "expect": { same three fields as smbios.json } }
```

The function under test takes the buffer `GetSystemFirmwareTable('RSMB')` returns: byte 0
`Used20CallingMethod` (ignored), byte 1 major, byte 2 minor, byte 3 `DmiRevision` (ignored), bytes 4-7
`Length` (u32 little-endian), then the table. A buffer shorter than 8 bytes is `missing` for every field.
The table is `raw[8 : 8 + min(Length, bytes present)]`: nothing past `Length` is read (a valid type-1
structure placed after the bound must be ignored), and a `Length` past the end is clamped (I23). Then
the same walk as `smbios.json`. Cases catch a reader that ignores `Length`, reads it big-endian, treats
`DmiRevision` as the minor version, or exchanges major and minor.

## linux-udev.json

```json
{ "name": "...", "text": "<whole /run/udev/data/b<maj>:<min> file>" | "text_hex": "<same, as raw bytes>",
  "expect": {"value": "..."} | {"reason": "..."} }
```

Exactly one of `text` (a JSON string, taken as its UTF-8 bytes) and `text_hex` (raw bytes: NUL, invalid
UTF-8) is present. Function under test: udev bytes to disk serial. Only lines starting exactly `E:` count; the key is
matched exactly (case-sensitive, no prefix/suffix match), the value is everything after the first `=`.
Candidates in order: `ID_SERIAL_SHORT`, `ID_SCSI_SERIAL` (priority, not line order); rule R (I12) decides.
Lines split on LF (`0x0A`) only: a lone CR, VT, FF, `0x1C`-`0x1E`, NEL (U+0085 or byte `0x85`), U+2028
and U+2029 do not end a line (I26), so a key after one of them is not at a line start. A trailing `\r`
is ASCII whitespace and is trimmed from a value. The whole file is never decoded as UTF-8: only the
value of the chosen key is judged, byte by byte (I7); invalid bytes in other lines are irrelevant.

## linux-tree/*.json (one manifest per file)

```json
{ "name": "<file name without .json>", "description": "...",
  "dirs":     ["relative/dir/that/may/be/empty"],
  "files":    { "relative/path": "exact UTF-8 text content" },
  "files_hex": { "relative/path": "exact bytes as lowercase hex" },        // optional
  "symlinks": { "relative/path": "relative target text, exactly as symlink(2) receives it" },
  "expect":   { "<source label>": {"value": "..."} | {"reason": "..."} },
  "detect":   [ { "name": "...", "namespace": "<uuid>", "sources": null | ["<label>", ...],
                  "allow_os_install_ids": false,
                  "expect": {"fingerprint": "<64 hex>", "source": "<label>", "strength": "<s>"}
                            | {"error": "no-usable-source", "reasons": [{"source": "<label>", "reason": "<r>"}, ...]}
                            | {"error": "invalid-namespace"} | {"error": "invalid-options"},
                  "note": "..." } ],
  "interpretation": ["I14"] }
```

**Materialising (I13).** Create a fresh temporary directory `R`. Process `dirs`, then `files`, then
`symlinks`. Every path is relative, uses `/`, and has no empty, `.` or `..` segment; create missing
parent directories; write `files` text as UTF-8 and `files_hex` as the given bytes, with no added newline; create each symlink with exactly the
target text given. Symlink targets are always relative to the link's own directory and always resolve
inside `R` (the validator checks both). No file or symlink lies below another symlink. Paths contain `:`
and the tree needs symlinks, so run these vectors on Unix hosts; a Windows runner skips them (the Linux
reader is not used there).

**Roots (I13).** A tree is one fake filesystem root. `sys/...` is `/sys`, `run/...` is `/run`,
`proc/...` is `/proc`, `etc/...` is `/etc`, `var/...` is `/var`. The reader under test must be pointable
at `R`: contract section 3.3 defines one injectable root prefix `R` that covers `/sys`, `/run`, `/proc`, `/etc`
and `/var` (an SDK may build separate per-directory roots from `R` internally).

**`expect`.** For each label present, run that source's Linux reader against `R` and compare. The
labels used are `boot-disk-serial`, `permanent-mac`, `smbios-system-uuid`, `smbios-serial`,
`os-machine-id`. A label that is absent is not asserted.

**`detect`.** For each entry run `Detector(namespace)`, with `sources` as the pin (`null` = default
order), `allow_os_install_ids` as given, against `R` as a Linux machine. Success: the
fingerprint hex, `source` and `strength`. Failure: `NoUsableSource` listing **every source tried, in the
order tried, with its reason**; `os-machine-id` is not tried (so not listed) unless it is pinned or
`allow_os_install_ids` is true (I19). `platform-uuid` on Linux is `not-on-this-platform`. An invalid
namespace or pin gives `invalid-namespace` / `invalid-options` and wins over `NoUsableSource` (I24).

**Reader semantics the manifests pin (I14-I18, I15, I17).**

- `boot-disk-serial`: in `proc/self/mountinfo` take field 3 (`maj:min`) of the **last** line whose
  field 5 (mount point) is exactly `/`. The `/boot` line in every manifest carries `/` as its field 4
  (root) on purpose. Resolve `sys/dev/block/<maj:min>` (a symlink). Loop: a directory containing a file
  `partition` becomes its parent directory; a directory containing a subdirectory `dm` or `md` becomes the
  target of its first `slaves/` entry in bytewise order of the entry name; otherwise stop. More than 32
  steps (a partition-to-parent or dm/md-to-slave hop is one step) is `io-error`. At the physical
  disk read `dev` (`maj:min`), then `run/udev/data/b<maj>:<min>` (candidates `ID_SERIAL_SHORT`,
  `ID_SCSI_SERIAL`), then, only if the disk name is exactly `nvme<N>n<M>`, `sys/class/nvme/nvme<N>/serial`
  (so `nvme0c1n1` has no fallback and the controller is never taken from a parent directory).
  Rule R over those candidates. Any absent link, file or empty `slaves/` is `missing`.
- `permanent-mac`: entries of `sys/class/net` (each a symlink to the device tree; follow it), sorted
  bytewise by name. An interface is a candidate only if: its name is not `lo`; its `addr_assign_type` file
  exists and trims to `0`; `<if>/device` is a symlink; `<if>/device/subsystem` is a symlink whose target's
  last component is not `usb`; its `address` file exists, is a valid MAC, and is not `00:00:00:00:00:00` or
  `ff:ff:ff:ff:ff:ff`. The first candidate wins. None is `missing`.
- `smbios-system-uuid`: `sys/class/dmi/id/product_uuid`, UUID text, then the gate. Absent file: `missing`.
- `smbios-serial`: `product_serial`, `board_serial` in `sys/class/dmi/id`, serial normalisation, gate, rule R.
- `os-machine-id`: `etc/machine-id`, `var/lib/dbus/machine-id`, machine-id normalisation, gate, rule R.

## detector.json

```json
{ "name": "...", "platform": "windows|macos|linux|ios|android|other", "namespace": "<string>",
  "sources": null | ["<label>", ...], "allow_os_install_ids": false,
  "readers": { "<reader key>": {"value": "..."} | {"reason": "..."}, ... },
  "expect": {"fingerprint": "<64 hex>", "source": "<label>", "strength": "<s>"}
            | {"error": "no-usable-source", "reasons": [{"source", "reason"}, ...], "reason"?: "not-on-this-platform"}
            | {"error": "invalid-namespace", "reads": 0} | {"error": "invalid-options", "reads": 0},
  "note": "..." }
```

Build the Detector with a **mock reader** per source. `readers` maps a reader key to the finished result
(normalised and placeholder-gated) that reader returns; a key that is not listed must never be read (the
mock fails the test if it is). Reader keys are the source labels of the platform's implemented sources
(contract section 3.2); on Windows `smbios-serial` has no reader of its own: it is the ordered fallback of
the two keys `smbios-system-serial` then `smbios-board-serial` (the board reader is called only if the
system serial is unusable; both always exist, so the reason of an unusable chain is the system serial's:
I24). A source the platform does not implement is `not-on-this-platform` without a read. For a
success, `source` is the label even when the Windows chain used the board serial, and `fingerprint` is the
hash of the winning value. For `no-usable-source`, `reasons` is every source tried in order; when it is
empty the error itself carries `reason: "not-on-this-platform"` (nothing hardware exists, I24).
`invalid-namespace` / `invalid-options` must be raised with **zero reader calls** (`reads: 0`), the
namespace checked first. Cases whose pin an SDK's types cannot express (an unknown label in an enum
API, `sources: []` where the API forbids it) are skipped by that SDK and counted in its test log.

## windows-buffers.json

`{ "storage_descriptors": [...], "disk_extents": [...], "adapters": [...] }`, each case `{name, ..., expect}`.

- `storage_descriptors[]`: `{buffer_hex, expect: {value}|{reason}}`. The buffer is what
  `IOCTL_STORAGE_QUERY_PROPERTY` returns. Serial = NUL-terminated string at the `u32` `SerialNumberOffset`
  (byte 24); offset 0, below 36, at or past the buffer end, an unterminated string, or a buffer shorter than
  36 bytes is `missing` (I25); then serial normalisation and the placeholder gate. The `Size` field is not consulted.
- `disk_extents[]`: `{buffer_hex, expect: {disk_number: n} | {reason: "missing"}}`. `VOLUME_DISK_EXTENTS`:
  `u32` count, 4 padding bytes, 24-byte extents with the `u32` disk number first. The lowest disk number
  (unsigned) of the **counted** extents; count 0 or `8 + 24 * count` beyond the buffer (computed without
  32-bit overflow) is `missing` (I25).
- `adapters[]`: `{adapters: [{adapter_name, if_type, if_index, physical_address_hex}], expect: {value}|{reason}}`.
  Keep `if_type` 6 or 71, a six-byte address that is not all-zero or broadcast; sort by `adapter_name` bytewise;
  the first wins; none is `missing` (I25).

## placeholders.json

`{ "lists": {"uuids": [...], "strings": [...]}, "cases": [ {name, kind: "uuid"|"string", value, expect: "placeholder"|"ok"} ] }`.
`is_placeholder(value)` takes an already-normalised (trimmed, non-empty) value. `lists` is the canonical
list for cross-checking an SDK's own table; an SDK must not read it at run time. Near-misses that must
be `ok`: `0000000000000001`, `Default string.`, `to be filled by o.e.m` (no final dot), two-character units
such as `abab`, UUIDs one digit away from a listed one.

## normalise.json

`{ name, kind, input, expect, version? }`. `kind` is one of:

| kind | input | function under test |
|---|---|---|
| `uuid-bytes` | 32 lowercase hex chars (16 bytes); `version: [major, minor]` required | raw SMBIOS UUID bytes to UUID, with the byte-order rule |
| `serial-bytes` | `input_hex`: raw bytes as lowercase hex (NUL, invalid UTF-8, high bytes) | serial normalisation on bytes |
| `machine-id-bytes` | `input_hex`: raw bytes as lowercase hex | machine-id normalisation on bytes |
| `uuid-text` | text as read from sysfs/IOKit | parse, trim, re-emit lowercase |
| `serial` | text (non-ASCII characters allowed; they are judged as UTF-8 bytes) | ASCII trim, byte check `0x20`-`0x7E`, case preserved |
| `mac-text` | sysfs `address` text | trim, validate, lowercase |
| `mac-bytes` | hex of the bytes (Windows `PhysicalAddress`) | six bytes to `aa:bb:cc:dd:ee:ff` |
| `machine-id` | text | ASCII trim, byte check `0x20`-`0x7E`, ASCII lowercase |

`expect` is `{value}` or `{reason: "missing"}`. The placeholder gate is not applied here (`mac-text` of
`00:00:00:00:00:00` is a value; the zero/broadcast exclusion is a reader selection rule).

## hardware-fingerprint.json

- `vectors[]`: `{name, namespace, source, strength, value, canonical, fingerprint, note?}`. Hash
  `(namespace, source, value)` and compare. `canonical` shows the exact string that is hashed, with the
  `0x1F` byte written as `<US>` (same convention as the v1 fixture). `value` is already normalised.
  `strength` must equal the source's contract strength.
- `invalid_namespaces[]`: `{name, namespace, source, value, expect: "invalid-namespace"}`. The call must
  fail with `invalid-namespace` and no hash. Includes a slug, uppercase and mixed-case UUIDs, empty,
  32-hex without hyphens, braces, `urn:uuid:` prefix, surrounding whitespace, wrong lengths, non-hex.

## metadata.json

`{ name, input, caller_metadata, expect, note? }`.

- `input`: `{"kind":"detected","source":"<label>","strength":"<s>"}` or `{"kind":"custom","value":"<string>"}`.
- `caller_metadata`: a JSON object, or `null` meaning the caller gave none (same result as `{}`).
- `expect`: `{"metadata": {...}}`, the complete object sent as the activation `metadata`
  (compare as parsed JSON; key order is not significant), or `{"error": "reserved-key"}`.
  A detected input yields `fingerprint: {scheme: "tamga-hw-v1", source, strength}`; a custom input yields
  `fingerprint: {scheme: "custom"}` and the custom string never appears in metadata. All other caller keys
  pass through unchanged. If the caller's metadata already has a top-level key `fingerprint` (any value,
  `null` included) the SDK refuses with a usage error. `reserved-key` is a tag local to these vectors: the
  contract names no error code; assert "usage error that identifies the reserved key" in the SDK's idiom (I20).

## Interpretation choices

Points on which the original contract was silent or ambiguous. The M0-2 review resolutions made most of
them normative; the ids stay so a case can be found (`grep '"I12"'`). **[contract]** means the contract
(section cited) now states it, so the vectors only encode it. **[vectors]** means the contract still
says nothing and the vectors' reading stands (flipping it means changing exactly the tagged cases).

- **I1** [contract 3.3 Windows 1] `smbios.json` `table_hex` is the structure table only; `version` is given separately.
- **I2** [vectors] In `smbios*.json` each `expect` field is `{value}` or `{reason}` (the contract wrote `system_uuid|reason`);
  the field is the output of walk + normalise + placeholder gate. Only `missing` and `placeholder` occur.
- **I3** [contract 3.3 Windows 1] A truncated structure (formatted area past the table end, or a string set whose double NUL
  is not in the table) makes all its fields `missing` and stops the walk; `length < 4` stops the walk; earlier fields stay.
- **I4** [contract 3.3 Windows 1] The walk stops at structure type 127; an absent type 127 is fine.
- **I5** [contract 3.3 Windows 1] The first type-1 and first type-2 structure are used; no fall-through to later ones.
- **I6** [contract 3.3 Windows 1] Type-1 UUID needs `length >= 0x18`; the serial index byte needs `length >= 0x08`;
  string index 0 or past the last string is `missing`; an empty string set has zero strings.
- **I7** [contract 3.4] ASCII-only, byte-based text rules: trim the six ASCII whitespace characters only; then empty, or any
  byte outside `0x20`-`0x7E` (control, `0x7F`, NUL, non-ASCII, invalid UTF-8), is `missing`; machine-id is lowercased with an
  ASCII fold; machine-id format is not validated. Applies to SMBIOS strings, udev values, sysfs files, descriptor strings.
- **I8** [contract 3.5] "One repeated character": whole value, case-sensitive, a single character counts, hyphenated
  UUIDs are not caught by it (only the four listed UUIDs are).
- **I9** [contract 3.5] `is_placeholder` compares the whole normalised value, ASCII case-insensitively, no substring match.
- **I10** [contract 3.4] Text UUID: trim, exactly `8-4-4-4-12` ASCII hex digits, else `missing`. `uuid-bytes` that are not 16 bytes: `missing`.
  Forms the contract does not mention (no hyphens, braces, `urn:uuid:`) are not pinned by any vector except non-ASCII digits (rejected).
- **I11** [contract 3.4] MAC text: six groups of two ASCII hex digits with `:`, else `missing`; bytes not six long: `missing`.
  Dash or dot forms are not pinned.
- **I12** [contract 3.3 "Ordered fallback"] Rule R for "X, then Y" within one source: skip absent candidates; first existing usable
  candidate wins; if none is usable, the first existing candidate's reason (`missing` if none exists). On Windows both serial
  candidates always exist. Duplicate udev keys: the first line wins.
- **I13** [contract 3.3 Linux] A tree is one fake root `R` with `sys/ run/ proc/ etc/ var/`; relative symlinks only; `dirs`,
  `files`, `files_hex`, `symlinks` materialised in that order. `permission-denied` and generic `io-error` are not materialised.
- **I14** [contract 3.3 Linux 1] mountinfo: field 3 of the **last** line whose field 5 is exactly `/`; malformed `maj:min` is `missing`.
- **I15** [contract 3.3 Linux 1] Chain markers: file `partition`, subdirectory `dm` or `md` (never names); first `slaves/` entry bytewise;
  more than 32 steps is `io-error`.
- **I16** [contract 3.3 Linux 1] The physical disk's `maj:min` is read from its `dev` file; the udev file is `run/udev/data/b<maj>:<min>`.
- **I17** [contract 3.3 Linux 1] NVMe controller is `nvme<N>` from a disk named exactly `nvme<N>n<M>`; multipath names (`nvme0c1n1`) and
  other names have no NVMe fallback; the parent directory name is never used.
- **I18** [contract 3.3 Linux 2] NIC eligibility: `addr_assign_type` exists and is `0`; `device` is a symlink; `device/subsystem` exists and does
  not end in `usb`; `address` is a valid non-zero non-broadcast MAC; `lo` excluded by name; any failing test skips the interface.
- **I19** [contract 3.2, 3.8] `detect` semantics: default order or pinned order; first usable wins; `NoUsableSource` lists the sources tried in
  order; `os-machine-id` is tried only with the opt-in; a pin that is empty, duplicate, unknown, or lists `os-machine-id` without the opt-in
  is `invalid-options` before any read.
- **I20** [contract 3.9] Reserved key: exact top-level `fingerprint`; presence refuses even for `null`. `reserved-key` is a tag local to the
  vectors (the contract says "usage error"); assert "a usage error that identifies the reserved key" in the SDK's idiom.
- **I21** [contract 3.7] Namespace: lowercase `8-4-4-4-12` hex, shape only (no version/variant check); uppercase is `invalid-namespace`.
- **I22** [vectors] JSON strings are text; bytes that are not valid text travel as `*_hex`. Non-ASCII text inputs are judged as their UTF-8 bytes.
- **I23** [contract 3.3 Windows 1] `RawSMBIOSData`: version from bytes 1 and 2, `Length` u32 LE at bytes 4-7, table bounded by `Length`
  clamped to the bytes present; a buffer under 8 bytes is `missing` for every field; bytes 0 and 3 ignored.
- **I24** [contract 3.2, 3.7, 3.8] Detector: the namespace is validated first, then the pin, both before any read, and either wins over
  `NoUsableSource`; no hardware source (empty order) is `NoUsableSource` with an empty attempts list and the reason `not-on-this-platform`;
  a source the platform does not implement is `not-on-this-platform` without a read (so macOS with the opt-in lists `os-machine-id` that way);
  the Windows serial chain reports the system serial's reason.
- **I25** [contract 3.3 Windows 2, 3] Windows buffers: descriptor offset 0, below 36, not below the length, or unterminated is `missing`; extent
  count 0 or not fitting (no integer overflow) is `missing`, lowest disk compared unsigned; adapters `IfType` 6/71 only, six-byte non-zero
  non-broadcast address, bytewise `AdapterName` sort, virtual adapters allowed. The descriptor `Size` field is not consulted.
- **I26** [contract 3.3 Linux 1] udev text: lines end at LF only; a key must be at a line start with exact `E:` and key; the file is never decoded as a whole.

Not pinned by any vector (see the generator report): `permission-denied` and generic `io-error` from real files; non-canonical UUID/MAC
separators; case-folded repeated characters; the `Size` field of a descriptor.
