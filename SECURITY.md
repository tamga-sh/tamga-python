# Security Policy

## Reporting a vulnerability

Please report suspected security vulnerabilities privately — do not open a public GitHub issue.
Email **security@tamga.sh** with a description of the issue, reproduction steps if available, and
the affected version. We aim to acknowledge reports within 3 business days.

## Crypto assumptions an integrator is trusting

This SDK reimplements the full offline-verification surface natively (via the
[`cryptography`](https://cryptography.io/) package), rather than binding to a shared C library.
Anyone embedding this SDK is implicitly trusting the following design decisions — read this
before relying on offline verification for anything security-sensitive:

### 1. Both offline file encryption keys are HKDF-SHA256 derived

Both derivations live in `src/tamga/crypto/hkdf.py` and are HKDF-SHA256 with a 32-byte output:

| File | Function | salt | ikm | info |
|---|---|---|---|---|
| `.lic` license file | `src/tamga/crypto/hkdf.py::derive_license_file_key` | `tamga:license-file-key-v1` | the license key | `license-file` |
| machine file | `src/tamga/crypto/hkdf.py::derive_machine_file_key` | `tamga:machine-file-key-v1` | the license key | the machine's fingerprint |

The license-file derivation used to be the license key's raw UTF-8 bytes zero-padded or
truncated to 32 — no hash, no KDF. That transform has been **removed, not deprecated**: the
module that implemented it no longer exists, so no caller can silently keep using the weaker
derivation. A stolen `.lic` under the old scheme was a dictionary attack against the license
key's own entropy rather than a 256-bit key space.

Because the machine-file `info` is the target machine's fingerprint, a machine file cannot be
decrypted anywhere but on the machine it was issued for. A license file is not bound to a
machine and uses a fixed `info`.

Both derivations still take the license key as `ikm`, so an encrypted file's confidentiality
remains bounded by that key's entropy — HKDF removes the trivial cleartext-in-the-key problem,
it does not add entropy that was never there.

### 1b. Every signature is ML-DSA-87 under a context string the caller's API picks

Every signature this SDK verifies is **ML-DSA-87** (FIPS 204, pure, hedged), the scheme Tamga API
0.6.0 and later produce. It replaced an unreleased ECDSA P-384 draft because every elliptic curve
falls to a quantum computer. Ed25519, ECDSA P-256/P-384 and every RSA scheme are removed, not
deprecated: no code path, fallback or flag accepts them.

Each signed format has its own FIPS 204 **context string**, so a signature made for one format
never verifies as another:

| Format | Context |
|---|---|
| licence file (`LicenseFile.verify*`) | `tamga/license-file/v1` |
| machine file (`MachineFile.verify*`) | `tamga/machine-file/v1` |
| offline proof (`verify_offline_proof_v3`) | `tamga/offline-proof/v3` |
| signed validation response (`verify_response`) | `tamga/validation-response/v1` |

**The context is never taken from the input.** The API the caller chose fixes it: `LicenseFile`
always verifies under the licence-file context and `MachineFile` under the machine-file one. The
certificate's `-----BEGIN ...-----` label lies outside the signed bytes, so it is only *checked*:
`LicenseFile.parse` refuses anything but `LICENSE FILE`, `MachineFile.parse` anything but
`MACHINE FILE`. A genuine machine file relabelled as a licence file passes that check and then
fails the signature, because the licence verifier never uses the machine-file context
(`tests/test_ml_dsa_vectors.py` pins both directions). The context is handed to
`cryptography`'s `MLDSA87PublicKey.verify(signature, data, context)`, which encodes it as FIPS 204
specifies (`0x00 ‖ len(ctx) ‖ ctx ‖ M`). Prepending the string to the message is a different
signature and is never done; a platform without a context parameter cannot verify Tamga
signatures at all. Passing any value other than the four contexts to
`src/tamga/crypto/ml_dsa.py::verify` is a `ValueError`, not a `False` verdict.

`src/tamga/checkout/license_file.py::LicenseFile.parse` accepts exactly two `alg` values —
`base64+ml-dsa-87` and `aes-256-gcm+ml-dsa-87`. Anything else, including every value an older
server issued, is rejected with a `ValueError`. **There is no fallback path**, so a caller holding
a file from an older server must check out a fresh one. `alg` lies outside the signature (the
context does not cover it either), so it is matched exactly (never by substring) *before* any
verification, and it is never used to choose the algorithm: there is only one. A directly
constructed file with an unknown `alg` is refused the same way at `verify` time, so it can never
be read as "plain".

The public key must be a 2614-byte ML-DSA-87 SubjectPublicKeyInfo: the fixed 22-byte prefix
`30820a32300b060960864801650304031303820a2100` followed by the 2592-byte raw key. Anything else
(another algorithm, ML-DSA-65, a PEM wrapper, a wrong length) is refused. A signature must be
exactly 4627 bytes (`src/tamga/crypto/ml_dsa.py`). ML-DSA signing is randomised, so the same
message signs differently each time; the tests verify signatures and never compare their bytes.

The signed `iat`/`exp`/`jti`/`kid` claims sit inside the signature
(`src/tamga/checkout/license_file.py::LicenseFileClaims`), and
`src/tamga/checkout/license_file.py::LicenseFile.verify` **enforces** `exp` via
`_enforce_expiry` with a deliberately small 60-second clock-skew tolerance
(`CLOCK_SKEW_TOLERANCE_SECONDS`). The client's clock is under the attacker's control, so a
generous allowance would just be a free extension on every expired file; pass a
server-supplied timestamp as `verify(..., now=...)` if you are defending against a user
winding their clock back.

Machine files are held to the same bar: `src/tamga/checkout/machine_file.py::MachineFile.parse`
requires the same two `alg` values, and `MachineFile.verify` enforces the same signed `meta.exp`
through the same `_enforce_expiry` and the same `CLOCK_SKEW_TOLERANCE_SECONDS`, raising
`MachineFileExpired` (a subclass of `LicenseFileExpired`). It takes the same `now=`
trusted-timestamp argument for the same reason. A machine file whose `exp` claim is absent never
expires — the server only writes `exp` when the checkout asked for a `ttl` — so an absent claim
is not treated as an error.

An expired-but-authentic file raises `LicenseFileExpired`, deliberately distinct from a
signature failure — see item 5.

`LicenseFile.is_expired()` checks the *unsigned* `expiry` metadata a `POST` checkout echoes
back. It is advisory only; the signed `exp` above is the enforced one.

### 1c. An encrypted machine file's `enc` is two base64 halves, not one blob

`src/tamga/checkout/machine_file.py::MachineFile.verify` splits an encrypted `enc` on a single
literal `.` and decodes `<nonce_b64>` and `<cipher_b64>` **independently**; the ciphertext half
already carries the appended 16-byte GCM tag. That is what the server's
`FieldEncryption::encrypt` emits. A `.lic` file is different — there the payload really is one
`base64(nonce ‖ ciphertext ‖ tag)` blob — so the two decryptors are not interchangeable.

This SDK previously decoded the whole string in one non-validating pass and sliced 12 bytes off
the front. In Python that produced the right bytes by coincidence rather than by design:
`base64.b64decode` silently discards any character outside the alphabet (including the `.`), and
`nonce_b64` is always exactly 16 characters, a whole number of 4-character blocks, so the
concatenation happened to decode to `nonce ‖ ciphertext`. The coincidence also meant an `enc`
containing arbitrary junk characters, an extra separator, or the single-blob layout was accepted
without complaint. Each half is now decoded strictly and its length checked.

The order is load-bearing and must not be rearranged: **verify the signature, then split, then
decode, then decrypt.** The signature covers the whole `enc` string — dot included — so nothing
attacker-controlled is decoded before it has been authenticated. Which branch to take comes from
`alg`'s encoding prefix, never from whether a `.` happens to be present.

Both file types now decode through one strict helper,
`src/tamga/checkout/_envelope.py::b64decode_strict` (alphabet-validating, padding-tolerant), so
neither can quietly drift back to the lax decode that hid this for two years.

### 1d. A verified payload's shape is checked before it is read

Passing the signature proves a payload is *authentic*, not that it is *well-formed*. Every field
read out of `data` afterwards is therefore guarded: `data` must be a JSON object, `id` (and, for
`.lic`, `type`) must be present, and `attributes`/`relationships` must be objects when present —
an explicit JSON `null` counts as absent, not as an error. Without those guards a `KeyError`,
`TypeError` or `AttributeError` escapes past the `ValueError` both `verify()` methods document,
and a caller written to that contract crashes instead of rejecting the file. No attacker without
the account's signing key can produce such a payload, so this is a robustness and error-contract
property rather than an authentication one.

### 2. Offline proofs are `v3.` only, and the signature is checked before the payload is read

`src/tamga/proof.py::verify_offline_proof_v3` accepts exactly `v3.<base64url payload>.<base64url
signature>`. Older proof formats (`v1x0`, `v2.`) are not accepted and have no fallback. The
signature (exactly 4627 bytes, context `tamga/offline-proof/v3`) covers the ASCII bytes of the middle base64url segment, so it is
verified over that segment *before* it is decoded or parsed as JSON; the key is chosen from the
key set by signature. A proof no key verifies is an `InvalidSignature` listing the kids tried, and
its payload is never decoded: the unverified `kid` claim does not choose the error. The SDK no
longer rebuilds the signed bytes itself (the old `build_proof_payload` is gone), so there is no
byte-exact JSON serialisation to drift out of step with the server.

### 3. Only `ML_DSA_87_SIGN` (or no scheme) is accepted for machine-file verification

The server has one signing scheme: a policy or licence `scheme` is `ML_DSA_87_SIGN` or null (null
means the same), and anything else is `422 SCHEME_NOT_SUPPORTED`. This SDK's
`src/tamga/checkout/machine_file.py::MachineFile.verify` mirrors that rejection via a dedicated
`SchemeNotSupportedError`, raised *before* any parsing or cryptographic operation is attempted —
it never falls through to a different verifier. `scheme` must come from an authenticated API
response (the license's own `scheme` field), never from the certificate being verified itself
(which is not covered by its own signature). Reading a policy never raises on a `scheme` string
this SDK does not know; the unknown value is carried through and only refused when used.

### 4. Signature coverage is `enc`'s base64 string, not its decoded bytes

Both `.lic` and machine-file signatures cover the ASCII/UTF-8 bytes of the `enc` field's base64
**string** — not the bytes obtained by decoding it. This is a wire-format detail, not a
weakening of the signature scheme itself, but it is the single easiest thing to get backwards
when modifying this code (see `src/tamga/checkout/license_file.py`'s module docstring and the
dedicated regression test guarding it).

### 4a. Signed validation responses travel in the body and are verified against one key

With `ResponseSigning` configured, validation requests carry
`Tamga-Accept-Signature: algorithm="ml-dsa-87"; nonce="…"` and a 2xx reply must be the envelope
`{"meta":{"signed":{"body","content_digest","signature_input","signature"}}}`
(`src/tamga/response_signing.py::verify_response`). The envelope is parsed strictly: duplicate
JSON keys, extra or missing members, non-string values and non-canonical base64 are all refused.
The signature base is the RFC 9421 subset the API documents, with the response digest
recomputed over the decoded inner body and the request digest recomputed from the bytes this SDK
sent (never read from the reply). The signature is verified only against the key named by
`keyid` under the context `tamga/validation-response/v1`; an unknown `keyid` is a failure, not a
reason to try other keys. A `keyid` naming a key that is not live is a failure too. Liveness is an
allowlist (`SigningKey.is_live`): `status` exactly `"active"` and no `retired` value, so an unknown,
missing or differently cased status is not live. A reply is always signed with the active key,
while licence files, machine files and offline proofs still verify under every key in the set
because they may predate a rotation. The caller receives the decoded inner body, never the envelope. A
signed reply that fails any check raises `ResponseSignatureInvalidError`, and a 2xx reply that is
not an envelope raises `ResponseSignatureMissingError` when `require=True`. There is no fallback to
an unsigned body, and no signature headers are read.

### 5. Verification failures are uniform *within* a step, not across all of them

Inside signature verification, every failure mode collapses to one answer: a wrong key, a
malformed key or signature, and a tampered message all make
`src/tamga/crypto/ml_dsa.py::verify` return `False`, which the
callers turn into a single `cryptography.exceptions.InvalidSignature`. No failure-mode-specific
signal is exposed for an attacker to probe against.

The steps themselves stay distinguishable on purpose, because a caller has to react differently
to each:

- `cryptography.exceptions.InvalidSignature` — the file is not authentic.
- `cryptography.exceptions.InvalidTag` — the signature verified, but AES-256-GCM decryption
  failed (wrong license key, or corrupted ciphertext).
- `tamga.checkout.license_file.LicenseFileExpired` — authentic, decrypted, but past its signed
  `exp`. A caller that cannot tell "expired" from "forged" either warns the user about tampering
  when their trial merely ended, or treats a forgery as a renewal prompt.
- `ValueError` — malformed input that never reached a cryptographic operation (bad PEM markers,
  bad base64/JSON, an `alg` outside the accepted set, a payload missing its signed `meta`).

## Dependency posture

- `cryptography` (pyca) is the sole crypto dependency — it wraps OpenSSL/BoringSSL and covers
  every primitive this SDK needs. The floor is **`cryptography>=48`**: 48.0.0 is the first release
  whose PyPI wheels can load an ML-DSA-87 key (47.0.0 added the `mldsa` module, with its
  `context` argument, only for AWS-LC/BoringSSL builds; its OpenSSL wheels raise
  `UnsupportedAlgorithm`). No alternate/backup crypto library (`pynacl`,
  `pycryptodome`, etc.) is used alongside it.
- `httpx` is the sole HTTP dependency. No `requests`/`urllib3` calls exist anywhere in
  `src/tamga/`.

## Supported versions

Security fixes are released against the latest minor version on the current major version line.
There is no long-term-support branch for older major versions at this time.
