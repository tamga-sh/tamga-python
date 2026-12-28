# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

`tamga-python` is the official Python SDK for Tamga, a license-management API. It is one of the
eight SDKs in the Tamga family; this package re-implements the full validation and
cryptographic-verification surface natively in Python, with no FFI binding and no native build
step.

The authoritative wire-level protocol reference (endpoints, field names, enum values, and the
**Known Server-Side Gaps** section — read that before touching anything protocol-shaped) lives
in the server repository, which is private; there is no public URL to link.

**Repo status:** fully implemented and published. Every module under `src/tamga/` has real, tested
logic — client/transport, license validation/check-in/checkout, machine checkout/management/offline
proof, components/processes, entitlements, error model. Published on PyPI as `tamga-sdk` via
Trusted Publishing (OIDC); the importable package name is `tamga`. All three crypto-bearing areas
— license checkout, machine checkout, offline proof — have each passed a mandatory
`security-reviewer` pass; see "Security-reviewer history" under Critical Dependency Notes below for
the specific findings, since they aren't otherwise surfaced anywhere outside commit message bodies.

## Architecture

Pure Python, no Rust extension, no native build step. `hatchling` build backend, src-layout.
`cryptography` (pyca) supplies every crypto primitive (ML-DSA-87,
AES-256-GCM, HKDF); `httpx` supplies the HTTP transport.

```
src/tamga/
├── __init__.py         # public re-exports: TamgaClient, TamgaConfig, errors, __version__
├── py.typed             # PEP 561 marker
├── client.py             # TamgaClient façade + namespaced sub-clients (licenses/machines/
│                         #   components/processes/entitlements/policies/releases/
│                         #   artifacts) + all endpoint methods + the two heartbeat schedulers
├── transport.py          # httpx wiring, 5 auth transports, header handling, URL builders
├── proof.py               # offline proof v3. only: verify_offline_proof_v3 + ProofResult
├── offline/               # module 21, air-gapped activation (see "Offline activation" below)
├── response_signing.py     # signed validation replies (RFC 9421 subset, ML-DSA-87)
├── fingerprint/
│   ├── components.py       # machine_fingerprint: canonicalise caller-chosen components (pure)
│   └── hardware/           # detect(): one hardware source, namespaced hash (tamga-hw-v1)
│       ├── model.py        # Source/Strength/SourceFailure, HardwareFingerprint, errors, ReadFailure
│       ├── detector.py     # Detector/detect/run_detection: namespace, pin, then reads in order
│       ├── readers.py      # per-platform readers keyed by source label (normalise + gate)
│       ├── linux.py / windows.py / macos.py   # the ONLY native/file access, one per OS
│       ├── smbios.py, udev.py, normalise.py, placeholder.py, fallback.py   # pure, vector-driven
│       └── namespace.py, metadata.py   # UUID namespace + hash; metadata.fingerprint (reserved key)
├── errors.py               # TamgaError hierarchy, JSON:API error envelope parsing
├── models/
│   ├── validation.py     # ValidationCode (25 members), ValidationMeta, ValidationResult
│   ├── license.py        # LicenseResource, LicenseScope, LicenseFileResource
│   ├── machine.py        # MachineResource, ComponentResource, ProcessResource, HeartbeatStatus
│   ├── policy.py         # PolicyResource + policy-derived enums, Entitlement
│   ├── release.py        # ReleaseResource (auto-update check)
│   ├── artifact.py       # ArtifactResource — a release's downloadable payload
│   ├── signing_key.py    # SigningKey — one published ML-DSA-87 key, current or retired
│   └── health.py         # HealthStatus — NOT a JSON:API resource, see below
├── testing/               # TEST-ONLY public signer: MlDsaTestKey + builders (see GOTCHAS); nothing imports it
│   ├── _key.py             # MlDsaTestKey (generate / from_seed, sign with a Tamga context), key sets
│   ├── _payloads.py         # minimal valid licence / machine / proof / response payloads
│   └── _builders.py          # signed .lic / machine file / v3 proof / signed response envelope
├── crypto/
│   ├── ml_dsa.py           # ML-DSA-87 verify (strict SPKI, 4627-byte sig, context strings) + `key_id`
│   ├── aes_gcm.py          # AES-256-GCM decrypt (both checkout flows)
│   └── hkdf.py              # HKDF-SHA256 key derivation (license file AND machine file)
└── checkout/
    ├── key_set.py         # SigningKeySet + kid selection (survives a signing-key rotation)
    ├── license_file.py    # .lic parse + verify pipeline (ML-DSA-87 only, enforces signed exp)
    ├── machine_file.py    # machine-file parse + verify pipeline (ML-DSA-87 only)
    ├── options.py         # LicenseVerifyOptions / MachineVerifyOptions
    ├── errors.py          # OfflineVerificationError family (stable .code each)
    └── pair.py            # verify_license_and_machine — the recommended entry point
```

**Vertical-ish grouping, not one flat client.** `TamgaClient` exposes `.licenses`, `.machines`,
`.components`, `.processes`, `.entitlements`, `.policies`, `.releases`, `.artifacts`, `.accounts`
sub-clients
instead of one giant method namespace —
mirrors the resource grouping in the Tamga API protocol specification, keep new endpoint methods on
the matching sub-client rather than bolting everything onto `TamgaClient` directly.

**Crypto stays out of `client.py`.** Signature verification and key derivation live under
`crypto/`, one primitive per file, so a security review can be scoped to exactly the files that
changed. `checkout/license_file.py` and `checkout/machine_file.py` orchestrate `crypto/` calls but
never implement a primitive inline.

## Dev Commands

This repo uses [`uv`](https://docs.astral.sh/uv/) for environment and dependency management.

```bash
uv sync --all-extras --dev   # install runtime + dev deps into .venv
uv run pytest                 # run tests
uv run pytest --cov=tamga --cov-fail-under=80 --cov-report=term-missing   # tests + coverage gate
uv run ruff check .            # lint
uv run ruff check --fix .       # lint, auto-fix
uv run ruff format .             # format
uv run ruff format --check .      # format check (CI mode, no writes)
uv run mypy src/                   # type check (strict mode — see pyproject.toml [tool.mypy])
uv build                            # build sdist + wheel
uv publish                           # manual/local publish — see "Release" below
```

There is no single `just check`-style umbrella command yet — CI runs each step above
individually; see `.github/workflows/ci.yml` for the exact order
(ruff check → ruff format --check → mypy → pytest+coverage).

## GOTCHAS

### This SDK's own crypto traps

- **Signing-message trap (license checkout).** The ML-DSA-87 signature in a `.lic` file covers
  `enc`'s **base64 string bytes** (`enc.encode("ascii")`), not `base64.b64decode(enc)`. Getting
  this backwards makes every signature fail to verify even with the correct key and data. See
  `checkout/license_file.py`'s module docstring and the dedicated regression test that covers it.
- **Both file-encryption keys are HKDF-SHA256 (`crypto/hkdf.py`).** They differ only in salt and
  `info`: license file uses salt `tamga:license-file-key-v1` + `info` `license-file`; machine file
  uses salt `tamga:machine-file-key-v1` + `info` = the target machine's fingerprint. The old
  zero-pad/truncate license-file transform and the `crypto/naive_key.py` module that implemented
  it are **removed, not deprecated** — do not reintroduce either, and treat any doc or comment
  still describing a "naive"/non-KDF license-file key as stale.
- **One signature algorithm: ML-DSA-87 (FIPS 204, pure, hedged), and nothing else (Tamga API
  0.6.0+).** It replaced an unreleased ECDSA P-384 draft; Ed25519, ECDSA P-256/P-384 and every RSA
  scheme were removed outright, with no transition period and no fallback;
  `tests/test_ml_dsa_vectors.py` and the `alg` tests pin that an old value is a verification
  error. License checkout: `alg` must be exactly `base64+ml-dsa-87` or
  `aes-256-gcm+ml-dsa-87`, and so must machine checkout's. Both `parse`s reject anything
  else *before* verifying (and `verify` re-checks, so a directly constructed file cannot be read as
  "plain"), and both `verify`s enforce the signed `meta.exp` claim through the *same*
  `_enforce_expiry` and the *same* `CLOCK_SKEW_TOLERANCE_SECONDS` (60s); do not define a second
  constant, or the two file types silently drift to different grace periods. Machine-file expiry
  raises `MachineFileExpired`, a subclass of `LicenseFileExpired` so one `except` covers both.
  `exp` itself is optional: a checkout made without a `ttl` produces a file with no `exp` that
  never expires, and an absent claim is not an error.
- **`alg` is matched exactly, never parsed.** It sits in the unsigned envelope, so the only safe
  treatment is membership in the closed two-value set (`VALID_ALGORITHMS`); the encoding prefix
  (`base64` vs `aes-256-gcm`) is read from the matched value, not from a split. The `scheme` a
  caller passes to `MachineFile.verify*` is only *checked* (`None` or `ML_DSA_87_SIGN` passes,
  anything else is `SchemeNotSupportedError`); it never selects a verifier. Reading a policy never
  raises on a scheme string it does not know (`LicenseScheme._missing_` keeps it as an `UNKNOWN`
  pseudo-member) — `LicenseScheme(raw)` used to raise `ValueError` for any new value.
- **ML-DSA-87 key and signature encodings are strict.** The public key is the 2614-byte SPKI DER:
  `crypto/ml_dsa.py::load_public_key` checks the length and the fixed 22-byte prefix
  (`SPKI_PREFIX`) and hands the 2592-byte remainder to `MLDSA87PublicKey.from_public_bytes`; the
  signature is exactly 4627 bytes. ML-DSA hashes internally, so pass the raw signed bytes, never a
  digest. Signing is randomised (hedged): the vendored vectors are verify-only and a test must
  never compare a regenerated signature. `cryptography>=48` is the floor — 48.0.0 is the first
  release whose OpenSSL wheels load ML-DSA keys (47.0.0 had the module only on AWS-LC/BoringSSL
  builds and its wheels raise `UnsupportedAlgorithm`, which `load_public_key` maps to a
  `ValueError` naming the floor).
- **Every signature carries a FIPS 204 context string, and the API called picks it — never the
  input.** `LICENSE_FILE_CONTEXT` (`tamga/license-file/v1`), `MACHINE_FILE_CONTEXT`
  (`tamga/machine-file/v1`), `OFFLINE_PROOF_CONTEXT` (`tamga/offline-proof/v3`) and
  `VALIDATION_RESPONSE_CONTEXT` (`tamga/validation-response/v1`) in `crypto/ml_dsa.py`. Each
  verifier hardwires its own: `LicenseFile` → licence, `MachineFile` → machine, `proof.py` →
  proof, `response_signing.py` → response. The certificate's `BEGIN` label is outside the signed
  bytes and attacker-controlled, so `parse` only *requires* it to match the class; never map
  label → context, or a genuine machine file would verify in a licence-file call. The context is
  passed as `verify(sig, data, context)`, which the library encodes per FIPS 204
  (`0x00 ‖ len(ctx) ‖ ctx ‖ M`); never emulate it by prepending the string to the message.
  `ml_dsa.verify` raises `ValueError` for any context outside the four (a programming error, not
  a forged-signature verdict). `alg` is not covered by the context either, so it stays pinned.
- **An encrypted machine file's `enc` is `"<nonce_b64>.<cipher_b64>"`.** Two *separately*
  base64'd halves joined by a literal `.`; the ciphertext half already includes the 16-byte GCM
  tag. A `.lic` file is the other layout — one `base64(nonce ‖ ciphertext ‖ tag)` blob — so the
  two decryptors are not interchangeable, and the server's own doc comment on
  `machine_file.rs:59` describing the blob layout for machine files is **stale and wrong**
  (reported upstream as `tamga-api-internal#2`; trust the code at `:79-84`). Python hid this for
  two years: `base64.b64decode` silently drops the `.` and `nonce_b64` is always 16 chars — a
  whole number of 4-char blocks — so the single-blob decode happened to produce the same bytes.
  Decode each half strictly (`validate=True`) and check its length. Order is load-bearing:
  verify the signature, *then* split, *then* decode, *then* decrypt.
- **Offline proofs are `v3.` only, and the signature covers the base64url *segment*.** The
  signature (exactly 4627 bytes, context `tamga/offline-proof/v3`) is over the ASCII bytes of the
  middle segment as transmitted, so verify it before decoding or parsing anything. `v1x0` and `v2.`
  are refused
  with no fallback; the SDK no longer rebuilds signed bytes, so there is no serialisation-order
  trap left.
- **`ML_DSA_87_SIGN` is the only licence scheme.** A null scheme means the same; `SchemeNotSupportedError`
  (`422 SCHEME_NOT_SUPPORTED`) is raised for everything else, ahead of any parsing or crypto.
  Do not let an old scheme fall through to another verifier — there is none.
- **`MachineOverLimitError` inherits `ValueError` on purpose — never remove that base.**
  `activate_machine`'s two rejection paths originally raised a bare `ValueError`. Narrowing them
  to a typed error would have been breaking, so the exception subclasses `TamgaError` **and**
  `ValueError`: existing `except ValueError:` handlers keep catching it, and it also becomes
  reachable through the `except TamgaError:` convention this SDK documents everywhere. The MRO is
  `MachineOverLimitError -> TamgaError -> ValueError -> Exception`, which resolves cleanly because
  both bases descend from `Exception` independently. Dropping `ValueError` in a later "tidy-up"
  would silently break callers; `test_over_limit_error_is_still_caught_by_a_bare_value_error_handler`
  and `test_over_limit_error_mro_keeps_both_bases_reachable` exist to stop that and must not be
  deleted. Carry `validation_code` (the equivalent `ValidationCode`) and `rolled_back` (`False` =
  refused at create, nothing to delete; `True` = created under a permissive overage strategy, then
  deleted) on it. Note the mixed signal this resolves: the offline parsers in `checkout/` and
  `proof.py` raise plain `ValueError` for malformed input, where "fail closed" is the right
  handling — an over-limit rejection must not land in that same bucket.
- **`pid` is a string on the wire.** `ProcessResource.pid` and `processes.create(..., pid=...)` are
  typed `str`, matching the server exactly. Reject `int` input at the call boundary; don't
  `str()`-coerce it — that hides a caller bug instead of surfacing it.
- **`memory` and `disk` are megabytes, not bytes.** The server's `machines` table documents the
  unit explicitly, and those columns feed the license's `machines_memory_count` /
  `machines_disk_count` totals that create-time and validate-time limit checks compare against.
  A caller reporting 16 GB as `17179869184` inflates the license total by ~1e6 and trips
  `MEMORY_LIMIT_EXCEEDED` on the next activation. Never document these as bytes.
- **`"DENY_ACCESS"` / `"NO_RESURRECTION"` are not real enum variants.** Freshly-created policies
  report these as their `overage_strategy`/`heartbeat_resurrection_strategy` defaults, but neither
  string is a valid member of `OverageStrategy`/`HeartbeatResurrectionStrategy`. Both silently
  behave as `NO_OVERAGE`/`NO_REVIVE` server-side — `PolicyResource` parsing must apply that
  fallback, not trust the field name's implication that access is denied by default.
- **`check_in_interval` is adverbial (`daily`), never a noun (`day`).** `policies/enums.rs:27`
  lists `["daily","weekly","monthly","yearly"]` and the column's `CHECK` constraint
  (`migrations/20240101000005:153-155`) rejects everything else. This SDK shipped the noun
  spellings through 1.0.4 *and* constructed the enum strictly, so every policy with a cadence
  configured raised `ValueError` out of `licenses.get_policy` / `policies.get` — the whole policy
  read, not just the cadence. It stayed invisible because every test used a policy with
  `require_check_in=false` and a null column; the fixture at `tests/test_policy_read.py:44` now
  carries a real `"daily"` and there is a parametrized test over all four values. **Do not
  re-narrow `CheckInInterval` and do not move the leniency into `from_api`.** It lives in
  `CheckInInterval._missing_` so every construction path gets it, the noun spellings are aliases
  (`DAY is DAILY`) so 1.0.x call sites keep matching, and `_missing_` scans members rather than
  re-entering `cls(...)`, which would recurse forever on an unknown value. An unknown cadence
  raising is also deliberate: `check_in_interval=None` already means "no cadence configured", so
  softening to `None` (tamga-swift's `init(rawValue:)` behaviour) would report no schedule on a
  license that has one.
  **The server does not honour the field either.** `check_in_interval_days`
  (`validate_license.rs:394-403`) matches the noun spellings, so no storable value hits an arm and
  `_ => 30` always wins — every cadence is enforced as thirty days. `tamga-api-internal#3`.
  Independent of the SDK bug; fixing this side did not fix that one.
  **Still missing:** `check_in_interval_count` is emitted (`policies/serializer.rs:34`) and is the
  multiplier on the period — count 2 plus `weekly` is every two weeks — but `PolicyResource` does
  not model it, so the cadence this SDK exposes is only half the answer. Harmless while the server
  ignores both, load-bearing the day `tamga-api-internal#3` is fixed. Not in scope for 1.1.0;
  needs its own item.
- **`max_memory` / `max_disk` are write-only server-side, and are no longer `PolicyResource`
  fields.** The columns exist (`policies/model.rs:187-188`, `Option<i64>`) and validation enforces
  them (`allows_memory`/`allows_disk`), and `POST`/`PATCH /policies` accept them in the request
  body — but **no serializer emits them**. `PolicyAttributes` (`policies/serializer.rs:22-53`) is
  the only response shape for the resource and it carries `max_machines`/`max_cores` and stops.
  Grep confirms it: every other hit is a query, a request body, or a test. So a read-only client
  can never populate them, which is why the two fields carried "always `None`" docstrings for as
  long as they existed. Removed from the dataclass in 1.1.0.
  **Two things not to undo.** (1) `PolicyResource.__getattr__` is a deliberate deprecation shim:
  it returns `None` for exactly those two names with a `DeprecationWarning` and re-raises
  `AttributeError` for everything else, so a `^1.0` consumer that auto-upgrades into 1.1.0 and
  reads `policy.max_memory` gets the same `None` it always got instead of a crash. Delete it in
  2.0.0 — not before, and not as tidying. (2) It is defined under `if not TYPE_CHECKING:` on
  purpose. A type-checker-visible `__getattr__` makes mypy accept *any* attribute name on the
  class, which would erase this dataclass's whole reason to exist and would give a caller no
  signal at all until the shim vanished under them. Hidden, mypy reports
  `"PolicyResource" has no attribute "max_memory"` at the caller's own line today while the
  runtime keeps working — verified, along with the fact that typos like `max_machiens` are still
  caught. Do not "fix" the conditional into an unconditional definition, and do not add a
  `# type: ignore` to make it visible.
- **A `kid` is SHA-384 over the SPKI DER *bytes*, not the base64 text.** `key_id`
  (`crypto/ml_dsa.py`) takes the decoded 2614-byte SPKI and returns the first **eight bytes** of its
  SHA-384, lowercase hex — sixteen characters, not eight. (The old rule hashed the published
  base64 string with SHA-256; both mistakes yield a plausible-looking wrong id.) Pinned by the
  server vectors in `tests/fixtures/ml_dsa/` and by `tests/test_signing_key_ids.py`, which also
  computes the wrong answers (base64 text, SHA-256) so the assertion that they differ is not
  vacuous. There is no "empty key" kid any more.
- **Key-set selection verifies first and never reads an unverified `kid` — do not invert it.**
  The claim lives *inside* the signed (and possibly encrypted) payload, so resolving by `kid`
  first would mean parsing attacker-supplied bytes before anything vouched for them, breaking the
  ordering rule `checkout/machine_file.py`'s module docstring states. `_resolve_signing_key` tries
  every candidate key against the signature; when all fail it raises `InvalidSignature` listing
  the set's own kids, without decoding the payload (an unauthenticated claim must not pick the
  verdict, so there is no "unknown key" error any more). Tests fail if the payload is decoded on
  either path. ⚠️ `tamga-rust` resolves by `kid` first instead. Both reach the same verdict on every
  file, but do not "align" this one to that one: this ordering is the one that holds this SDK's
  own stated invariant, and it additionally tolerates a server that mislabelled a key (selection
  matches the published `kid` **or** the locally computed one, and `SigningKeySet.inconsistent_keys`
  reports the disagreement).
- **Every new key-set failure is a `ValueError` subclass, and `InvalidSignature` still means
  forged.** `SigningKeyError(ValueError)` is the base, so a caller written as the documented
  `except (ValueError, LicenseFileExpired):` keeps catching every rejection — the same contract
  gap that was a HIGH finding when `data["id"]` leaked `KeyError` past it. "Signature is bad" stays
  `InvalidSignature` on the new entry points exactly as on the old ones; do not convert it.

- **Hardware detection lives in `tamga.fingerprint.hardware`; `machine_fingerprint` still reads
  nothing.** `detect(account_uuid, *, sources=None, allow_os_install_ids=False)` reads ONE source
  (never a hash of several), hashes `(scheme, ns, source, value)` through `machine_fingerprint`, and
  returns a `HardwareFingerprint` whose `repr` shows source and strength only. Contract and shared
  vectors: `tests/fixtures/hardware/` (byte-for-byte copy, `PROVENANCE.md`, `MANIFEST.sha256`; the
  vendored `generate/` folder is the one thing ruff skips). Rules that are easy to break:
  - **No process, ever** (`wmic`, `ioreg`, `dmidecode`): `ctypes`/`winreg`/file reads only, one file
    per OS. Windows and macOS code only runs on its own CI runner; the host mypy never sees it, so CI
    also runs `mypy --platform win32` and `--platform darwin`.
  - **`SourceFailure` is a `str` subclass.** `isinstance(x, str)` is True for a failure, so always test
    `isinstance(x, SourceFailure)` first (`fallback.first_usable` had exactly this bug).
  - **Text is judged as bytes, ASCII only.** Never `str.strip()`, `.lower()`, `isdigit` or `\d` on a raw
    value; `normalise.py` owns trimming and folding.
  - **Memory hygiene (contract 3.11.3) is partial by nature.** Every `ctypes` buffer that held a raw
    value is zeroed with `ctypes.memset` in a `finally` once its bytes are copied out (`windows.py`,
    `macos.py`). The copies are immutable `bytes`/`str`, which Python cannot wipe; they live until
    hashed. Do not claim more than that, and do not add "secure" wrappers that pretend otherwise.
  - **Read raw bytes, never a C string:** `winreg.QueryValueEx` and `CFStringGetCString` truncate at
    the first NUL and would hash only the part before it; the contract says such a value is
    `missing`. `windows._query_registry_value` (`RegQueryValueExW`) and `CFStringGetBytes` keep it.
    System DLLs load by full System32 path; files are opened non-blocking and must be regular.
  - **Order of checks:** namespace (lowercase UUID, uppercase refused), then the pin
    (`InvalidOptionsError`: empty, duplicate, unknown, or `os-machine-id` without the opt-in), then
    reads. No hardware source (empty order) is `NoUsableSourceError` with EMPTY `attempts`.
  - **Activation stamps `metadata.fingerprint`** on `activate_machine`/`activate_machine_idempotent`:
    the detected scheme/source/strength, or `{"scheme": "custom"}` for a plain string (a behaviour
    change from before 1.4.0), and refuses a caller's own `fingerprint` key with
    `ReservedMetadataKeyError` before any request.
  - Existing installs keep their stored fingerprint; `detect()` never reads a stored one and the SDK
    never rewrites one (contract 9a). Do not add "upgrade on start-up" helpers.
- **The server rates the fingerprint; the SDK only reads the rating** (`tamga-api` 0.5.2). A machine
  carries `fingerprint_scheme`, `fingerprint_source`, `fingerprint_strength` and
  `fingerprint_below_minimum`; a policy carries `fingerprint_min_strength`; `GET /machines` takes
  `filter[fingerprint_strength]` (one CSV value, `machines.list(fingerprint_strengths=[...])`; an empty
  list sends nothing). `models.machine.FingerprintStrength` is the **server's** spelling (`HARDWARE`,
  `HARDWARE_WEAK`, `OS_INSTALL`, `CUSTOM`, `UNREPORTED`), not `fingerprint.hardware.Strength` (the
  lower-case label this SDK *claims* in `metadata.fingerprint`; the server ignores the claim and rates
  from the source). It is a `str` Enum whose `_missing_` builds a pseudo-member named `UNKNOWN` that keeps
  the raw string (`is_known` is `False`), so a new server level never fails a machine or policy; compare
  with `==`/`is_known`, never `is`, for unknowns. All four machine attributes and the policy one default
  (`None`/`UNREPORTED`/`False`): an older server and a `.mach` issued before it omit them and must keep
  decoding. They sit after `raw` on `MachineResource` (and last on `PolicyResource`) so positional
  construction keeps its 1.x order: adding them is a minor. There is no ordering on the enum on purpose;
  `fingerprint_below_minimum` is the server's verdict against the policy's *current* minimum and only
  flags, never refuses. The `.mach` signature covers `enc`'s base64 string and is checked before any
  parse, so the new fields cannot change what verifies. `parse_fingerprint_strength` refuses a
  non-string (`ValueError`) rather than coercing it.
- **`machine_fingerprint` canonicalises; it does NOT read hardware.** The server stores
  `fingerprint TEXT NOT NULL` with no length limit, no `CHECK` and no normalisation, unique per
  `(license_id, fingerprint)`, and all eight SDKs send the caller's string byte-for-byte — so
  `"ABC-123"`, `"abc-123"` and `" ABC-123 "` were three machines on three seats, with nothing to
  surface the mistake because each activation succeeds. `machine_fingerprint` is a **pure**
  function over caller-chosen labelled components: `lowercase_hex(SHA-256(UTF-8(canonical)))`
  where `canonical` is `"tamga-fingerprint-v1"` and each `label=trimmed_value` joined by U+001F,
  sorted bytewise.
  **Do not make it read hardware identifiers.** What identifies a machine is a product decision —
  a cloned VM template shares them, a container has none, a replaced motherboard changes them —
  and no default is right for both a desktop app and a Kubernetes sidecar. Eight independent
  implementations would also disagree, and the failure would be silent double-billing.
  ⚠️ **Do not add Unicode normalisation, even though Python has `unicodedata.normalize` in the
  stdlib.** That is precisely the trap: NFC needs a new dependency in Rust and Go and ICU or
  hand-rolled tables in C11, so a rule eight ports cannot implement identically would give one
  machine two fingerprints depending on which SDK the app was written in. Adding it here makes
  Python the outlier. `test_values_are_not_unicode_normalised` fails if someone does.
  ⚠️ **Never replace the explicit `ASCII_WHITESPACE` strip set with a bare `str.strip()`.** Python
  reports `"\x1f".isspace()` as `True`, so an argument-less strip removes the unit separator
  itself — turning `"\x1fabc"`, which must be *rejected*, into an accepted `"abc"` — and also
  removes U+00A0, which is not ASCII whitespace and must survive into the digest. Both divergences
  are invisible in Python and disagree with the other seven ports. Two tests pin it.
  Rejections raise `FingerprintComponentError(ValueError)` and are **never** silently repaired:
  stripping a control character or de-duplicating a repeated label would map two different inputs
  onto one seat, which is the same bug class the module exists to close. Nothing validates behind
  an `assert` — `python -O` strips those, which was a real finding in this repo.
  The vectors at `tests/fixtures/fingerprint/fingerprint.json` are third-party (generated by an
  independent SHA-256 implementation, not by any SDK) and shared across all eight ports; read
  their `_spec` block before touching the algorithm. `<US>` in the file's `canonical` strings is a
  display placeholder for the real U+001F byte.

- **`tamga.testing` is a test-only signer and must stay unreachable from production code.**
  It lets an application's own tests produce signed `.lic`/machine files, `v3.` proofs and
  signed validation envelopes in the server's exact format (public since 1.6.1). Rules:
  nothing under `src/tamga/` outside `testing/` may import it (`test_the_production_package_does_
  not_import_the_test_signer` pins that); the private key has no export and no import of any other
  format, and `repr` shows the `kid` only; `sign` accepts only the four Tamga contexts, and
  `sign_with_raw_context` exists for negative tests alone; builders reuse the verifiers' own
  constants (`PEM_HEADER`, `ALG_*`, `request_digest`, the HKDF derivations), never a second copy.
  The README's "Testing your integration" example is executed by `tests/test_testing_signer.py`.
  Do not move any verifier logic into it.

### 2026-11 security hardening (read before touching verification)

- **Verified != yours.** One account has one signing key set shared by all its products, so a
  signature only proves "some product of this account". `LicenseVerifyOptions.expected_product_id`,
  `TamgaConfig.product_id` and the client-side scope assertion (`_assert_scope`) are the
  defences; do not weaken any of them, and keep the assertion even though the server enforces
  `scope` (an old server drops it silently on `validate-key`).
- **Check order is contract (B3, revised 2026-12-01).** signature → `require_encrypted` →
  decrypt → payload shape (`product_id`/`policy_id`) → plain-file key compare → **product/policy**
  → `exp`/`require_expiry`/`iat` → licence state → entitlements (exact, case-sensitive). Errors
  from the first six steps never expose the licence or claims; file-`exp`, `LicenseExpired` and
  `LicenseSuspended` carry them *because* product/policy already passed. `enforce_license_state`
  defaults to **on**.
- **Machine ids are required everywhere.** `license_id` and `policy_id` must be present on every
  verified `.mach` at every entry point; absent is a payload error. The server has signed them
  since 2026-09-06, so older cached files are refused (re-check-out). The server's own ML-DSA-87
  machine-file vector lives in `tests/fixtures/ml_dsa/ml_dsa_vectors.json` and carries every
  attribute the server serializes (no `account_id`, which the resource never has), so
  `tests/test_ml_dsa_vectors.py` verifies it end to end. Tests built with our own signer
  for the full attribute set and the required-ids cases are in
  `test_machine_file_full_attributes.py` and `test_offline_hardening.py`.
- **Trust anchor.** Installed apps verify only against keys compiled into the build and never
  merge keys from `accounts.signing_key_set()` — that method is for vendor backends and build
  tooling. Do not reintroduce "fetch the set again when a file fails" advice for client
  apps (README, docstrings and `tests/test_trust_anchor_docs.py` pin the wording).
- **`exp` has no server default.** `meta.exp = min(now+ttl, licence.expiry)`; with neither it is
  absent and the file never expires on purpose (perpetual on-prem licences). Do not describe a
  server default ttl anywhere; `require_expiry` is the app's choice.
- **`activate_machine` rolls back on any non-`VALID` verdict except `HEARTBEAT_NOT_STARTED`** (a
  machine created a moment ago cannot have pinged) and reports a failed rollback
  (`ActivationRollbackFailed`, code `ACTIVATION_ROLLBACK_FAILED`, a subclass of
  `ActivationRejected`) instead of swallowing it. A network/5xx/429 while validating is not a
  verdict and deletes nothing.
- **Scope assertion is fail-closed** (`_assert_scope`): under `scope.product`/`scope.policy` a
  2xx reply whose `product_id`/`policy_id` is absent *or* different is flipped. Quick-validate is
  a flat reply with no licence data, so it cannot be asserted: a pinned or scoped client must use
  `validate_by_id`.
- **Signed validation replies (A5, ML-DSA-87)** are requested and verified in `_request_with_retry`
  only. The request body is serialised once there (`_encode_json_body`), those bytes are both
  sent and hashed, and a body means the 5-component form with the extra
  `"content-digest";req` base line (recomputed from the sent bytes, never read from the reply);
  no body means the 4-component form; the wrong form is `RESPONSE_SIGNATURE_INVALID`.
  The signed 2xx reply is a **body envelope**,
  `{"meta":{"signed":{"body","content_digest","signature_input","signature"}}}` (API D6: ~6.2 KB
  of base64 would overflow a proxy's response-header buffer), so no signature headers are read
  and no `Accept-Encoding: identity` is sent — the digest covers the decoded inner `body`.
  `verify_response` parses it strictly (duplicate keys anywhere, extra/missing members,
  non-string values and non-canonical base64 are refused), verifies against the `keyid` key only
  (refused unless `SigningKey.is_live`: status exactly `"active"`, no `retired` value, an
  allowlist; files and proofs still accept every key)
  under `tamga/validation-response/v1`, and returns a rebuilt `httpx.Response` carrying the inner
  body — never the envelope, never an unsigned fallback. `require` applies to 2xx only; a non-2xx
  reply is returned untouched. The nonce factory is injectable (`ResponseSigning.nonce_factory`)
  for the 11 vectors in `tests/fixtures/ml_dsa/response-signature.json` (version 4,
  byte-identical to the API's copy). `alg` is `ml-dsa-87`, `content_digest` is `sha-512`, the
  signature is 4627 bytes.
- **Secrets never print.** Auth dataclasses are `repr=False` with a redacting `__repr__`;
  `LicenseResource.__repr__` redacts `attributes["key"]`; `LicenseFile.enc`/`MachineFile.enc` are
  `repr=False` (a plain `.lic` `enc` is base64 of the key). Transport errors are re-raised
  scrubbed of query strings and credentials (`_send`).

### Server behaviour this SDK has to match

Verified against the server source. Where an older note in this file said otherwise, the note was
wrong — these replace it.

- **Auth IS enforced.** License-key auth (`Authorization: License <key>`, and the `license:<key>`
  Basic sub-form) is only accepted when the license's policy sets `authentication_strategy` to
  `LICENSE` or `MIXED`. The column defaults to `TOKEN`, and `NONE` behaves identically at that
  gate, so the server answers `401 LICENSE_NOT_ALLOWED` (`errors.LicenseNotAllowedError`) until
  someone turns license-key auth on. Treat that as a configuration precondition, never as a
  retryable auth failure. Likewise `expiration_strategy: REVOKE_ACCESS` stops an expired license
  from authenticating at all (`401 LICENSE_EXPIRED`); the other three strategies still
  authenticate it and report expiry via the validation `meta.code`.
- **19 of 24 `ValidationCode` values are reachable.** Model all 24 with the lenient
  unknown-value fallback. `ENTITLEMENTS_MISSING` and `FINGERPRINT_SCOPE_MISMATCH` are
  genuinely emitted — `scope.entitlements` and `scope.fingerprint` are enforced (codes compared
  case-insensitively and de-duplicated, satisfied by policy-inherited entitlements too; the
  fingerprint matches any machine on the license regardless of heartbeat status). Since the API
  patch `HEARTBEAT_NOT_STARTED`/`HEARTBEAT_DEAD` come from the fingerprint scope under
  `policy.require_heartbeat` and `TOO_MANY_USERS` from all three validate routes; none of the
  three joins `activate_machine`'s over-limit set. Still unreachable: `BANNED`,
  `COMPONENTS_SCOPE_MISMATCH`, `NOT_FOUND` (raw HTTP 404 instead), and
  `CHECKSUM_SCOPE_MISMATCH`/`VERSION_SCOPE_MISMATCH` — the latter two because those scope keys are
  *rejected* rather than evaluated (see below).
- **`scope.version` / `scope.checksum` are rejected, not ignored.** The server fails the whole
  validate call with `422 SCOPE_NOT_SUPPORTED` (pointer `/meta/scope`) the moment either key is
  present, before any validation runs — the caller gets no `meta.valid` at all. `_scope_to_dict`
  therefore does not emit them. Keep the fields on `LicenseScope` (removing a public field is
  breaking) and keep them out of the request.
- **Machine creation enforces limits.** `POST /machines` checks machines/cores/memory/disk through
  the policy's overage strategy *before* inserting, returning `422 MACHINE_LIMIT_EXCEEDED` /
  `CORE_LIMIT_EXCEEDED` / `MEMORY_LIMIT_EXCEEDED` / `DISK_LIMIT_EXCEEDED`. Under a permissive
  overage strategy the create still succeeds and the limit only surfaces at validate. Both paths
  must stay in `activate_machine`: create-time 422 raises without a rollback DELETE (no row
  exists), validate-time over-limit deletes the row first. The uniqueness pre-check runs before
  the limit checks, so a duplicate fingerprint always yields `409 FINGERPRINT_TAKEN`.
- **Request-body shape is PER-ENDPOINT: some take a JSON:API envelope, some take a flat object.**
  Responses are enveloped throughout; requests are not, and there is no rule to infer either from.
  The only reliable source is the handler's own body struct.
  - **Enveloped** — `POST /machines` (`create_machine.rs`, reads
    `body.data.relationships.license.data.id`) and `PATCH /machines/{id}`
    (`update_machine.rs:16-26`, `UpdateMachineRequest { data: { type, attributes } }`).
  - **Flat** — `POST /components` (`create_component.rs:13-20`,
    `CreateComponentBody { machine_id, fingerprint, name, metadata }`) and `POST /processes`
    (`create_process.rs:13-19`, `CreateProcessBody { machine_id, pid, metadata }`). Only
    `metadata` carries `#[serde(default)]`, so an enveloped body fails deserialization on every
    other field and axum answers **422** — which is what this SDK did to both endpoints until
    `fix/component-process-request-shape`. (`application/vnd.api+json` is accepted by axum's
    `Json` extractor — its suffix is `json` — so the request reaches deserialization rather than
    being turned away as an unsupported media type. That is why the failure is 422 and not 415.)
  - **`meta`-wrapped** — `validate` (`{meta:{scope,skip_touch}}`), both check-outs
    (`{meta:{encrypt,ttl}}`), `generate-offline-proof` (`{meta:{dataset}}`); all optional bodies.
  - **Bare field** — `validate-key` (`ValidateKeyBody { key }`).

  `tests/test_request_wire_shapes.py` asserts the enveloped and flat cases side by side precisely
  so "normalize them to match" fails loudly. Never assert a request body with
  `body["data"]["attributes"][…]` lookups on a flat endpoint: that is how this bug survived — the
  test pinned the broken shape instead of catching it, the same way tamga-dotnet's fixtures hid
  the mirror-image defect on the *response* axis for the same two endpoints. Prefer whole-body
  equality, which cannot pass against an extra wrapper.
- **`GET /licenses/{id}/entitlements` cannot be paginated.** The listing unions direct and
  policy-inherited rows, so the server accepts `page[after]` and ignores it — every "next page"
  repeats the first. `entitlements.list` must send an explicit `limit` (the SDK sends the server
  max, 100), must never return a `next_after`, and `list_all` must be a single request. Looping
  here hangs the process. The listing tops out at 100 effective entitlements with no total count,
  so a negative `has_entitlement` is only authoritative below that ceiling. Entitlements carry an
  `inherited` flag, and `entitlements.get` resolves direct attachments only — it 404s for an
  inherited row, so list-then-get-each is not a valid pattern here.
  `/machines/{id}/components` and `/machines/{id}/processes` are different: keyset paging
  genuinely works on both, and the cursor reaches the query.
- **`GET /machines` is the one OFFSET-paginated route on this surface.** It takes `page[number]` /
  `page[size]` (aliases `page` / `limit`), `sort`, `order`, and the filters
  `filter[q|license|owner|group|platform]`, and answers with
  `meta.page{number,size,total,totalPages}` — note the lone camelCase key in an otherwise
  snake_case protocol. `machines.list` therefore returns `OffsetPage`, not `Page`: the keyset
  `Page` synthesizes its cursor from `len(items) == limit`, which is wrong here and is exactly the
  shape of the bug that made `list_all` loop forever. `page[after]` on this route is accepted and
  ignored, and so is a page number on a keyset route.
- **There is no exact fingerprint filter, and an online machine may carry no license id.**
  `filter[q]` is a substring `ILIKE` over `name`/`hostname`/`fingerprint`, truncated to 200
  characters, so `machines.find_by_fingerprint` narrows with it and then compares exactly in
  Python — both approximations run toward a superset, so it never returns the wrong machine.
  `license_id` is a **required** argument, not an optional narrowing: `MachineResource.license_id`
  is filled when the server sends it (a verified machine file always has it), but an older server's
  online response may omit it, so `filter[license]` is the only thing scoping the result that this
  SDK may rely on — an unscoped hit is a row the caller cannot reliably attribute. (`filter[license]` is genuinely applied, unlike `page[after]` on
  entitlements: `queries.rs:257` → `any_uuid("m.license_id", …)` → a bound `= ANY($n)` at
  `list_filter.rs:256-263`.) The scan is bounded three ways (`max_pages`, the server's
  `totalPages`, an empty page) and written as a `range`, not a `while`.
- **Never omit `limit` on a keyset list call.** The server defaults to 25 and exposes no `links`
  or `meta.page` there, so an omitted page size makes truncation indistinguishable from
  completion. Send `MAX_PAGE_SIZE` and derive the cursor from that known value. `machines.list`
  sends an explicit page size too, but for a different reason: `total` already makes truncation
  visible, so it is about predictability rather than detection.
- **`409 FINGERPRINT_TAKEN` is a re-activation, not a failure — *within one license*.** The
  server checks uniqueness *before* the quota limits precisely so a repeat activation reports the
  conflict rather than `MACHINE_LIMIT_EXCEEDED`; its comment reads "already activated, carry on".
  `machines.activate_machine_idempotent` catches it and recovers the machine via
  `find_by_fingerprint(..., license_id=...)`. Two rules on that path, both load-bearing:
  - **Never validate-and-roll-back.** `activate_machine` deletes the machine it created on an
    over-limit verdict; doing that to a pre-existing row would destroy a seat the caller never
    asked to touch.
  - **Never recover across licenses.** All three strategies' `EXISTS` checks
    (`service.rs:52-84`) include the caller's own license — `UNIQUE_PER_LICENSE` binds
    `license_id = $2`, `UNIQUE_PER_POLICY` joins `l.policy_id = $2` where `$2` is *this license's*
    policy (`create_machine.rs:88-102`), `UNIQUE_PER_ACCOUNT` covers the account — so a genuine
    same-license re-activation always conflicts and is always found by a license-scoped lookup.
    An empty lookup therefore means the conflict came from **another** license, and that machine
    is not ours to hand back: the client would heartbeat and check it out while this license's
    `machines_count` stayed at zero, which is the seat-sharing `service.rs:47-50` says the wider
    scopes exist to prevent, and the caller could not reliably detect it because the online
    resource does not always carry a license id. Re-raise the conflict. (tamga-js ships the same behaviour; a divergence between
    two SDKs on one 409 is worse than either choice alone.)
- **Nothing reaps process rows.** `DELETE /processes/{id}` exists and returns `204`; no scheduled
  job calls anything equivalent, so a process that stops pinging holds its `max_processes` slot
  forever. `processes.delete` is the raw route and `ProcessHeartbeatScheduler.dispose` pairs it
  with `stop()` (tolerating an already-deleted row, propagating everything else) — `stop()` alone
  leaks the slot, which is the whole reason `dispose` exists.
- **The license read routes are not license-scoped.** `GET /licenses/{id}` and
  `GET /licenses/{id}/policy` call `LicensePolicy.require_read` and nothing else — no
  `require_license_scope` — so any authenticated license key reads every license in the account,
  `attributes.key` in plain text included. The SDK cannot fix it; it must not describe the surface
  as safe. Reported upstream.
- **`/v1/health` is the only route outside `/v1/accounts/{account_id}`.** It is on the
  public-route allowlist (`require_auth.rs:53`, pinned by the test at `:147`) and bypasses the
  `Host`-header allowlist (`host_auth.rs:23`), and its handler returns a **bare**
  `{status, version, uptime_secs}` — not a JSON:API document, so it must not go through
  `parse_response`'s envelope unwrap. `transport.build_root_url` builds the account-less origin;
  `TamgaClient.health` sends an absolute URL through the same client so it keeps the pool and the
  429 backoff. Diagnostic value: health succeeding while everything else 403s with "The Host
  header does not match any configured host" identifies a `TAMGA_ALLOWED_HOSTS` problem, not a bad
  token.
- **`429` is live and handled client-side.** The limiter buckets per `(caller, route pattern)`,
  and with proxy headers untrusted every caller shares one bucket per route — a fleet throttles
  itself on exactly the calls it makes on a timer. `client.py`'s `_request_with_retry` retries
  while the server answers `429`, using `_retry_delay` (server `Retry-After` preferred but capped
  at 60s, else jittered exponential backoff) and `_is_retryable` (every `GET`, plus seven `POST`
  actions: `validate`, `validate-key`, `check-in`, `check-out`, `ping`, `ping-heartbeat`,
  `reset-heartbeat`). Note `/actions/ping-heartbeat` does **not** end with `/actions/ping` — that
  suffix matches only the process route — so it needs its own entry; leaving it out silently
  dropped the machine heartbeat under throttling. Both heartbeat writes are bare idempotent
  `UPDATE`s, so repeating them is safe. Creates stay excluded — retrying `POST /machines` risks
  burning a second seat. When the retry budget is spent the caller gets `errors.RateLimitedError`
  carrying `retry_after`.
- **`GET /signing-keys` is unreachable with a license key, and an empty result marks a pre-patch server.**
  `accounts/policy.rs:16-18` gates it on `account.read`, which `Role::LicenseToken`'s fixed
  permission set does not contain (`shared/authz/mod.rs:241-267`) — and unlike `policies.get` /
  `licenses.get_policy` there is no second route serving the same resource under a permission it
  does hold. The embedded client doing offline verification is exactly the one that gets `403`, so
  `SigningKeySet.from_public_keys` (pin keys at build time) is the documented answer, not a
  fallback.
  Separately, an empty `{"data": []}` marks a server older than 0.6.0: the API now publishes every
  account's ML-DSA-87 key from creation, with `algorithm: "ml_dsa_87"`.
  Retired keys **are** returned, newest first; that is the whole point of the route.
- **The signing-key resource `id` IS the `kid`, and `publicKey` is its one camelCase attribute.**
  `accounts/serializer.rs:119-123` sets `id: k.kid` with a comment saying exactly that, which is
  why a fetched key needs no local hashing — `key_id` is for the pinned/offline case and
  `SigningKey.kid_is_self_consistent` is a cross-check, not a requirement. `SigningKeyAttributes`
  (`:108-117`) is snake_case except for an explicit `#[serde(rename = "publicKey")]`, so it joins
  `productId` and the two file-resource bags on the short list of camelCase attributes; the
  spelling is pinned by `tests/fixtures/signing_keys/list_response.json`, whose keys were derived
  from the Rust struct rather than from this SDK's field names. `retired` is **absent, not null**,
  while a key is active (`skip_serializing_if`).
- **`Tamga-Environment` is sent from `TamgaConfig.environment`** on API requests only, never to
  `/v1/health` or a presigned storage URL (environments are EE; CE answers `402 EE_REQUIRED`).
- **The installation identity is never silently recreated.** An unreadable stored blob raises; a
  new identity is a new seat. The next heartbeat sequence is saved before the ping returns, and the
  boot nonce is never persisted (`src/tamga/installation.py`).
- **The heartbeat window comes from the policy, and the SDK now reads it.** It is
  `policy.heartbeat_duration`, falling back to 600s only when that column is unset — not a fixed
  constant. `HeartbeatScheduler`'s default ~200s interval is sized against the *fallback*; use
  `HeartbeatScheduler.for_policy(machines, machine_id, policy)` (window / 3, floored at 1s via
  `heartbeat_interval_for_policy`) with a policy from `licenses.get_policy(license_id)`.
  ⚠️ **Both schedulers now hold that floor themselves, so an interval passed by hand is not
  honoured verbatim below one second.** The rule, stated so no reader has to run it: a
  non-positive `interval` becomes the scheduler's recommended default (200s machine, 10s
  process) and a positive one below `MIN_HEARTBEAT_INTERVAL` is raised to one second.
  `timedelta(seconds=40)` stays 40s; `timedelta(milliseconds=500)` becomes 1s;
  `timedelta(microseconds=1)` becomes 1s; `timedelta(0)` and a negative become the default.
  Nothing raises. ⚠️ Do **not** "improve" this back into a guard on the non-positive case
  alone — that was the first shape it shipped in, and it was rejected on measurement.
  `time.sleep` *honours* a sub-second request, so there is no runtime threshold to key a
  narrower rule to: measured on CPython 3.13 a bare sleep loop turns ~1,368,000/sec at
  `sleep(0)`, ~163,000/sec at `sleep(0.000001)` and ~696/sec at `sleep(0.001)`, the last to
  within 1.4x of what was asked. A rule keyed to what the runtime refuses to honour clamps
  `timedelta(0)` and passes a positive interval issuing 163,000 authenticated pings a second;
  that describes where a number came from, not what it does. The floor costs nothing a policy
  can ask for, because `heartbeat_duration` is an integer-**seconds** column. ⚠️ **And liveness
  is judged on truncated whole seconds**, which is what makes the flat floor safe on a short
  window: `heartbeat_status_within` computes `(Utc::now() - hb_ts).num_seconds() <= window_secs`
  and `num_seconds()` truncates (`Duration::milliseconds(1999).num_seconds() == 1`), so a
  machine first reads `DEAD` at `window_secs + 1` seconds and every window carries one free
  second. Do **not** restate that as "DEAD once the age passes the window" — the pessimistic
  reading makes a 1s window look unserveable at a 1s ping when it has 2s of slack. What the
  floor does cost is `HEARTBEAT_PINGS_PER_WINDOW`'s two-loss promise on windows under 3s:
  `heartbeat_duration` 3 is where floor and divisor agree, 2 keeps one spare ping, 1 keeps none.
  The one window that cannot be held is `0` — and note that this SDK reaches that verdict by a
  different route than tamga-js, because `effective_heartbeat_window_seconds` treats a
  non-positive `heartbeat_duration` as unset while the server's own
  `COALESCE(p.heartbeat_duration, 600)` substitutes only for `NULL`. The whole table is pinned
  by value in `tests/test_policy_read.py`.
  **Route matters:** `GET /policies/{id}` authorizes on `policy.read`, which is *not* in the
  license-token permission set (`tamga-api/src/shared/authz/mod.rs:236-261`), so `policies.get`
  403s under license-key auth; `GET /licenses/{id}/policy` authorizes on `license.read`, which is,
  so `licenses.get_policy` works. Do not schedule off a response's `next_heartbeat_at`: it is
  computed from whichever window the answering query joined, so create / ping-heartbeat /
  reset-heartbeat / `PATCH /machines/{id}` all use the 600s fallback while `GET /machines/{id}`,
  the machine list, check-out and offline-proof use the policy — and nothing on the wire says
  which kind you are holding.
- **The heartbeat loop must not stop on any status.** State the rule as the general one:
  `HeartbeatScheduler.run_forever` pings until `stop()`, until the runtime cancels it, or until
  the ping raises. It reads nothing off the response to decide whether to continue. Do not
  reintroduce a status-based stop condition in any form. The only terminal signal is a `404` from
  the ping, which propagates to the caller for re-activation.
- **Whether `heartbeat_status` can say `DEAD` depends on whether the server wrote or read.** A
  response the server built off a write it just performed cannot: `ping-heartbeat` writes
  `last_heartbeat_at = NOW()` and derives the status from that same timestamp (age ~0 → always
  `ALIVE` or `RESURRECTED`), `reset-heartbeat` nulls it (`NOT_STARTED`), `POST /machines` never
  sets it (`NOT_STARTED`); validation's own `HEARTBEAT_DEAD` is a separate `meta.code`, not this
  field — since the API patch it comes from the fingerprint scope under `policy.require_heartbeat`
  (see the reachability bullet above), not from a write here. **Machine checkout is a
  read** — it resolves the row by id, with the policy joined and nothing just written — so the
  status inside the signed machine-file payload is a genuine staleness verdict and can be `DEAD`.
  This repo surfaces it: `checkout/machine_file.py` parses `heartbeat_status` (leniently, with a
  `NOT_STARTED` fallback for unrecognized values) onto the `MachineResource` that
  `MachineFile.verify` returns. So the enum member is live, not forward-compatibility ballast —
  never delete it or the `heartbeat_status` field. (`generate_offline_proof` resolves the machine
  the same way, but this SDK returns only a `ProofResult` from it. `machines.get` and
  `machines.list` are reads too and report it truthfully. `PATCH /machines/{id}` is the awkward
  middle case: it writes, but never to `last_heartbeat_at`, so it *can* say `DEAD` — except its
  `UPDATE ... RETURNING` does not join `policies`, so it judges against the 600s fallback.)
  `run_forever` used to
  `break` on a `DEAD` response: unreachable on the ping route, and catastrophic if it ever had
  fired, since the break was permanent with nothing to restart the loop. A `DEAD` reading from
  *any* source still means only "last ping older than the window", never "row deleted" —
  `require_heartbeat` defaults to `false`, so a default policy culls nothing and the next ping
  revives the machine anyway.
- **`reset_heartbeat` and `generate_offline_proof` always 403 under license-key auth.** Both are
  gated on the caller's *role* (admin / developer / product token / environment token), not just a
  permission, and a `LicenseToken` holds none of them — even though it does hold
  `machine.proofs.generate`. `ping_heartbeat` is permission-only and works. Document the 403;
  don't present `reset_heartbeat` to an embedded license-key client as a recovery tool.
- **`quick_validate` skips its write when an `Origin` header is present.** The server suppresses
  the `last_validated_at` update on any quick-validate request carrying `Origin`, and the response
  is byte-identical either way. This SDK never sends `Origin` — keep it that way, and never add
  it to a non-cookie transport. When the write must happen, use `POST validate`
  (`validate_by_id`), which has no `Origin` branch.
- **`204` from the upgrade check means two things, and the SDK must not collapse them.**
  `GET /releases/actions/upgrade` is a live `OptionalAuth` handler taking four **required** query
  params — `product`, `platform`, `filetype` (one word), `version` — plus optional `channel` and
  `constraint`. It answers `204 No Content` both when nothing newer exists
  (`upgrade_release.rs:62-63`) *and* when something newer exists that this license is not entitled
  to (`:92-100`); the server's own comment says a denial in the second case would leak "a newer
  release exists but you can't have it". `releases.check_for_upgrade` returns `None` for both and
  documents it as *no update is available to you*, never "you are up to date" — there is no
  client-side way to separate them and there should not be. A **suspended** license is a distinct
  `403` (`:77-81`), not an ambiguous `204`. An older note here claimed the endpoint 500s and
  forbade building against it — that was wrong. Response signing (RFC 9421 subset) was dead code on the old server; the 2026-11 contract makes the validation endpoints sign on request — see the hardening gotchas below.
  **The artifact routes are no longer walled off** — see the next bullet; the note that said they
  were is stale as of `tamga-api@e6d317b`.
- **Artifacts are readable and downloadable with a licence key — as of `tamga-api@e6d317b`.**
  `artifact.download` previously appeared in *no* role's default list, and `effective_permissions`
  intersects the bearer and token sets with the bearer side coming solely from
  `role.default_permissions()`, so the grant was not recoverable by configuring the token either.
  That commit added it to `Role::LicenseToken` (`shared/authz/mod.rs:262-265`, alongside the
  `artifact.read` that was already there) and routed a real handler. `artifact.create`/`update`/
  `delete` are still absent from that role, so create/update/delete/upload stay out of scope and
  `ArtifactsClient` deliberately models only the read half.
  **Three traps on this surface, all measured:**
  - **The download answers `303 See Other`** to a short-lived presigned URL on a *third-party
    storage host*. An SDK that lets its HTTP client follow that redirect with the request's
    `Authorization` header still attached hands the licence key to the storage provider. This SDK
    is protected twice over and both halves must stay: it always sends `?redirect=false` (which
    returns the artifact resource with `redirectUrl` populated and a `200`), **and** the
    `httpx.Client` is left at httpx's default `follow_redirects=False`, which `TamgaClient` does
    not override. `ArtifactsClient.download` then fetches that URL through the same client with
    **no auth applied at all** — not stripped, simply never added, since the client holds no
    default headers. Do not "tidy" that second request onto `_send_raw_response`; that function's
    whole job is to apply `config.default_auth`. `tests/test_artifacts.py` pins the two protections
    independently, so losing either one alone still fails.
  - **`ArtifactAttributes` is `rename_all = "camelCase"` AND carries explicit
    `#[serde(rename = "created")]`/`#[serde(rename = "updated")]`** (`artifacts/serializer.rs:20`,
    `:34-37`). So the wire names are `redirectUrl` but `created`/`updated` — **not**
    `createdAt`/`updatedAt`. Applying camelCase uniformly yields two silently-null timestamps
    rather than an error. Identical exception-inside-the-exception to `ReleaseAttributes`, and this
    repo has already shipped the mirror-image bug once, on `productId`. The fixtures in
    `tests/fixtures/artifacts/` have their keys derived mechanically from the Rust struct, with the
    derivation recorded in each file's `_provenance` block.
  - **The download handler enforces the owning release's read gate as well as the permission.**
    `enforce_release_access` (distribution strategy, suspension, expiry, entitlement) runs on the
    release that owns the bytes, so a CLOSED release's binary is refused even to a caller holding
    `artifact.download`. **A `403` here is therefore not diagnosable as an auth
    misconfiguration.** Note the asymmetry: `list` and `get` check the permission *only*, so an
    artifact's metadata is readable for a release whose bytes are not.

  `redirectUrl` is **absent, not null**, on list and show (`skip_serializing_if`), and
  `ArtifactAttributes` carries no `release_id` and no `relationships`, so an artifact cannot be
  attributed back to its release from a show response — same shape as `MachineResource` carrying
  no `license_id`. The presign `ttl` is `[60s, 1 week]` under `PRESIGN_TTL_INVALID`, a **different**
  range and a different code from checkout's `TTL_INVALID` (`(0, 31536000]`); do not collapse them.
  Omitting `ttl` means the server's own 300s default, not "no expiry".
- **Attribute CASING is per-resource, and `releases` is the one that bites.** Most attribute
  structs are snake_case; exactly 10 of the server's 67 carry `rename_all = "camelCase"`. Three are
  SDK-relevant:
  - `ReleaseAttributes` (`releases/serializer.rs:24`) — **`product_id` goes over the wire as
    `productId`.** `_parse_release_resource` reads it with a bare subscript, so getting this wrong
    is a `KeyError` on every real upgrade response, not a silently missing field.
  - `LicenseFileAttributes` (`licenses/serializer.rs:196`) and `MachineFileAttributes`
    (`machines/serializer.rs:136`) — also camelCase, but every field is a single word
    (`certificate`, `algorithm`, `includes`, `ttl`, `expiry`, `issued`), so it is invisible today.
    A multi-word field added to either would arrive camelCased.

  `MachineAttributes`, `PolicyAttributes`, `LicenseAttributes`, `ComponentAttributes` and
  `ProcessAttributes` are snake_case, so this cannot be applied as a blanket rule in either
  direction.

  **The exception inside the exception:** `ReleaseAttributes.created_at`/`updated_at` would become
  `createdAt`/`updatedAt` under `rename_all`, but each carries an explicit
  `#[serde(rename = "created")]` / `#[serde(rename = "updated")]` (`serializer.rs:41,43`), and an
  explicit rename overrides `rename_all`. They are `created`/`updated`, exactly like every other
  resource. Camel-casing them while fixing `productId` breaks two fields that are already right —
  `tests/test_releases_upgrade.py` fails in **both** directions on purpose.
- **`http://` hosts are preserved.** `build_base_url` upgrades a bare host to `https` but keeps an
  explicit `http://` scheme — a self-hosted deployment may serve plain HTTP, and rewriting the
  scheme made it unreachable with no useful diagnostic.
- **The default timeout is 45s, above the server's own 30s.** At an equal 30s the two race and a
  slow request surfaces as a local timeout with no `X-Request-Id`, instead of the server's `504`,
  which carries one.

## Offline activation (module 21)

`src/tamga/offline/` is the air-gapped activation flow; the contract is `docs/sdk.md` section 19 and
`docs/plans/21-offline-activation.md` in the API repository (amendments A1-A20 win over the first draft).

- `request.py` builds the `tor1.` text with members in the contract's order (never a sorted map: the
  server hashes the text as sent) and mirrors every rule the server enforces. `bundle.py` opens a
  `.tamga`: signature first, under context `tamga/offline-bundle/v1`, checked over the base64 string
  `enc` before it is decoded, then one opaque `OfflineBundleInvalid` for every failure.
- `state.py` seals the record (AES-256-GCM, key = HKDF of licence key + account + product +
  fingerprint, AAD `tamga-offline-state/v1`); `file_backend.py` is the atomic, symlink-refusing file
  store. The plaintext layout is this SDK's own, not a cross-SDK format.
- `activator.py` holds the order of checks (import: envelope, signature with `active` keys, identity,
  tombstone, pending, replay/outdated, time, pair verifier) and the single clock read per public call.
  `verify_installed` accepts any key of the set; only an import restricts to `active`.
- The vectors in `tests/fixtures/offline/` are vendored from the API repo (`PROVENANCE.md` pins the
  commit and SHA-256s; `tests/test_offline_vectors_provenance.py` fails on a hand edit). Never
  regenerate them here. ML-DSA signing is randomised: vectors are verify-only.
- `tamga.testing` carries the bundle builder (`OfflineBundleParams.answering`, `build_offline_bundle`);
  the production package must never import `tamga.testing` (a test runs the import in a subprocess).
- Round-4 rules (A21-A24): `pending_receipts()` re-mints a receipt older than 7 days; the state file is
  checked on the opened handle only (no lstat comparison: a concurrent store is not tampering); a pending
  request more than 300 s ahead of the trusted time is not live; every refused vector is the bare opaque error.
- Round-5 rules (A39-A47): importing an `activate`/`renew` bundle removes the pending receipts of that
  bundle's `machine_id` in the same locked write; the default state file is
  `offline-state-python-v1.bin` (`offline-state-<sdk>-v1.bin` per SDK, key derivation and AAD unchanged);
  a request this SDK refuses to build is `OFFLINE_CONFIG_INVALID` (`InvalidOfflineRequest`) or, over
  1536 bytes, `OFFLINE_REQUEST_TOO_LARGE` (`OfflineRequestTooLarge`), never the server's wire code
  `OFFLINE_REQUEST_INVALID`; a refused receipt is cleared with `clear_deactivation_receipt(jti)`.
- The licence key lives only in a `Secret` and the sealing key; a test greps every repr, str and error
  for it. Do not add a field that holds it in the clear.

## Testing

- Coverage gate: `--cov-fail-under=80`, enforced in CI via `pytest --cov=tamga --cov-fail-under=80`.
  Run the same command locally before opening a PR.
- Fixtures live in `tests/conftest.py` (mock-transport HTTP client, throwaway ML-DSA-87
  keypairs from `tests/ml_dsa_support.py`, whose signers take an explicit `context`) and `tests/fixtures/` (sample `.lic`/machine-file certificates, canned JSON:API error
  bodies) — reuse these rather than hand-rolling new keypairs or HTTP mocks per test file.
  `httpx.MockTransport` is a hard requirement for HTTP tests; do not spin up a real server or mock
  at the `requests` level.
- The three crypto-bearing areas — license checkout, machine checkout, offline proof — require a
  **mandatory, non-skippable** `security-reviewer` pass before merge. A `python-reviewer`-only pass
  is not sufficient for them.
- **A fixture written from this SDK's own field names proves nothing.** It encodes the same
  assumption the parser makes, so it agrees with the bug and disagrees with the server.
  `tests/fixtures/releases/upgrade_response.json` exists because the inline fixture it replaced
  spelled the owning product `product_id` — the *dataclass* field's name — while the server emits
  `productId`. The test passed; `check_for_upgrade` raised `KeyError` against every real response.
  Its keys are derived mechanically from the Rust struct, and the file records that provenance.
  This is the same rule as the next bullet, on the response-shape axis rather than the crypto one.
- **Never prove a wire format with a fixture this SDK generated.** `tests/fixtures/ml_dsa/` holds
  the licence-file, machine-file, offline-proof and signed-response vectors copied byte for byte
  from the API repository (see its `PROVENANCE.md`, API 0.6.0); `test_ml_dsa_vectors.py` (including the `wrong_context` set),
  `test_offline_proof_v3.py` and `test_response_signing.py` iterate them. Refresh by re-copying
  the whole set, never by editing a vector. Machine-file verification was broken in all eight SDKs
  for two years precisely because every repo round-tripped through its own encoder, so CI stayed
  green while nothing the server emitted could be opened. Self-signed certificates remain fine
  for *post-authentication* robustness tests (see `tests/test_checkout_hardening.py`) — a
  different question from "does the wire format match". The vectors are **verify-only** because
  ML-DSA signing is randomised: never assert that a regenerated signature equals a committed one.
- **The fingerprint vectors are third-party and shared across all eight SDKs.**
  `tests/fixtures/fingerprint/fingerprint.json` was generated by an independent SHA-256
  implementation, not by any SDK — the same rule as the machine-file and signing-key fixtures.
  `tests/test_fingerprint.py` **iterates** the file rather than restating its contents, so a
  refreshed vector set takes effect by dropping the file in; it also asserts the vector counts,
  because a parametrised test over an emptied list passes vacuously. The three invariants that
  matter each have a *pair* of vectors and an extra test asserting the relationship between them
  (`two_sorted` == `two_unsorted`, `whitespace_trimmed` == `single`, `case_preserved` != `single`),
  because iterating alone would still pass if two vectors drifted to the same stored digest.
- **The signing-key `kid` known answers are independent.** `tests/test_signing_key_ids.py` checks
  `key_id` against the server vectors and against digests computed with `hashlib` in the test
  itself, and asserts that the two wrong rules (SHA-384 of the base64 text, SHA-256 of the DER)
  give different ids, so the positive assertion alone cannot pass by accident.
- Golden-byte/known-answer tests matter more than structural-equality tests for the crypto paths —
  e.g. the vendored ML-DSA-87 vectors must verify, and the HKDF
  derivation test must assert an exact 32-byte key for a fixed input, not just "produces 32 bytes".

## Critical Dependency Notes

- **`cryptography` (pyca) is the sole crypto dependency.** It wraps OpenSSL/BoringSSL under the
  hood and covers every primitive this SDK needs (ML-DSA-87, AES-GCM) plus HKDF. Do not add `pynacl`, `pycryptodome`, or any other crypto library as an alternate/backup for
  something `cryptography` already covers — that doubles the audit surface for no benefit.
- **`httpx`, not `requests`.** Async-capable, has first-class `MockTransport` support for tests,
  and is what `transport.py` and `tests/conftest.py` are built around. Don't introduce `requests`
  or `urllib3` calls anywhere in `src/tamga/`.
- **`mypy --strict`.** Every public function needs real type hints, not `Any` escape hatches,
  except where a value is genuinely opaque server-side (e.g. token strings — see the `tok-` prefix
  gotcha below).
- **mypy 2.x is in use (`>=1.8,<3`).** The old `<2` pin existed only because mypy 2.0 dropped
  `python_version = "3.9"` as a check target; with the floor at Python 3.10 (`[tool.mypy]
  python_version = "3.10"`, `requires-python >= 3.10`) it no longer applies, and `uv.lock` holds
  mypy 2.4.1, verified clean on Python 3.10 and 3.13. Keep `[tool.mypy] python_version` equal to
  the `requires-python` floor.
- **Python floor is 3.10** (dropped 3.9 in 1.3.0). Python 3.10 itself reached end of life in
  October 2026; whether the floor should move again is the owner's decision, not a tidy-up.
- **Every issued server token is `tok-`-prefixed regardless of documented type.** Do not build
  prefix-based token type detection into `transport.py`; treat all bearer tokens as opaque strings.

**Security-reviewer history (back-filled from commit messages — not previously surfaced here).**
License checkout, machine checkout, and offline proof have each undergone an independent
`security-reviewer` pass, all in commit `d0524d8`: license checkout approved with no findings;
machine checkout had 2 MEDIUM findings fixed (the `alg` field wasn't validated against a closed
vocabulary); offline proof had 1 HIGH finding fixed (`build_proof_payload` was missing
`ensure_ascii=False`, which would have silently diverged from the server's UTF-8 wire output for any
non-ASCII field value). All three fixes are live in the current code; this note exists so the review
trail is discoverable without archaeology through commit history.

**ML-DSA-87 migration (API 0.6.0).** Every verification path was rewritten around one primitive
(`crypto/ml_dsa.py`), with a per-format FIPS 204 context string. It needs its own mandatory `security-reviewer` pass before release; the history
below predates it and does not cover it.

**Second machine-checkout pass (machine-file v2, PR #25).** Re-reviewed after the v2/`+v2`,
dot-separated-`enc` and `meta.exp` work. No CRITICAL and no bypass: verification order, `alg`
handling (never selects a primitive), expiry enforcement, AES-GCM parameters and the 1 MiB
envelope cap all held under adversarial probing, and two suspected defects carried over from
sibling SDKs were **disproven here** — `cryptography`'s `load_der_public_key` accepts the server's
PKCS#1 `RSAPublicKey` DER as well as SPKI (both encodings really are reachable: `extract_public_key`
emits PKCS#1, `key_material.rs` stores SPKI on the account), and `ec.ECDSA(hashes.SHA256())` hashes
the message itself, so this SDK must pass raw `enc` bytes and **not** `SHA-256(enc)`. (Historical: the RSA and P-256 paths and their tests were removed with the ML-DSA-87 migration.
The "pass raw bytes, never a digest" point still holds for ML-DSA-87.) One HIGH was fixed: `data["id"]`,
`data["type"]` and a non-object `attributes`/`relationships` leaked `KeyError`/`TypeError`/
`AttributeError` past the documented `Raises: ValueError` on both `verify()`s — the license path
had no `isinstance(data, dict)` guard at all. Two LOWs were fixed: `LicenseFile.verify_with_claims`
decrypted the file a second time behind an `assert` that `python -O` strips (now one shared
`_verify`, mirroring `MachineFile`), and the `.lic` path decoded `enc` non-strictly (now the shared
`_envelope.b64decode_strict`, so neither file type can drift back to a lax decode). One LOW was
**not** fixed on purpose: a malformed `public_key` and a forged signature both surface as
`InvalidSignature`, because the crypto wrappers deliberately return a uniform "not valid" for
untrusted input rather than handing a caller — who may be the attacker — an oracle distinguishing
"your key is wrong" from "your signature is wrong".

## Release

`release-please` (config: `release-please-config.json`, manifest:
`.release-please-manifest.json`) tracks `pyproject.toml`'s `version` and
`src/tamga/__init__.py`'s `__version__` together, opening/updating a release PR with the generated
changelog on every push to `main`. Publishing to PyPI happens in the **same workflow run**, in a
`publish` job gated on the `release-please` job's `release_created` output, via
`pypa/gh-action-pypi-publish@release/v1` using **PyPI Trusted Publishing (OIDC)** — there is no
`PYPI_API_TOKEN` secret in this repo, and one should not be added. Do not "fix" that gating into
a separate `on: release: types: [published]` trigger: release-please creates the GitHub Release
with this workflow's own `GITHUB_TOKEN`, and GitHub's loop-prevention means such an event never
triggers another run (the reasoning is repeated in `release.yml` itself).

**Manual/local publish** (only if ever needed outside CI): `uv publish`, not `twine` — keep the
tooling consistent between CI and any manual escape hatch.

## Branch & Commit Convention

Branches: `feat/*`, `fix/*`, `chore/*`, `refactor/*`, `docs/*`
Commits: [Conventional Commits](https://www.conventionalcommits.org/) format (`feat: …`, `fix: …`,
etc.) — `release-please` parses these to compute the next version and changelog entry, so
non-conforming commit messages silently produce no release.
