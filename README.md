# tamga-sdk

[![PyPI version](https://img.shields.io/pypi/v/tamga-sdk.svg)](https://pypi.org/project/tamga-sdk/)
[![CI](https://github.com/tamga-sh/tamga-python/actions/workflows/ci.yml/badge.svg)](https://github.com/tamga-sh/tamga-python/actions/workflows/ci.yml)
[![codecov](https://codecov.io/gh/tamga-sh/tamga-python/branch/main/graph/badge.svg)](https://codecov.io/gh/tamga-sh/tamga-python)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Official Python SDK for Tamga. Integrate license activation, offline verification, and machine
management into your Python applications.

Pure Python — no Rust extension, no native build step. Every cryptographic primitive (ML-DSA-87,
AES-256-GCM, HKDF-SHA256, SHA-384/SHA-512) comes from the
[`cryptography`](https://cryptography.io/) package (48.0.0 or later); HTTP transport is
[`httpx`](https://www.python-httpx.org/).

> **Upgrading to the ML-DSA-87 release (needs Tamga API 0.6.0 or later).** Tamga API 0.6.0 signs
> everything with **ML-DSA-87** (FIPS 204) and dropped Ed25519, ECDSA P-256/P-384 and RSA with no
> transition period. This SDK version verifies only ML-DSA-87, so against an older server every
> signed artifact is refused and there is no fallback:
>
> - **Raise `cryptography` to 48.0.0 or later.** It is the first release whose wheels can load an
>   ML-DSA-87 key; the SDK now requires `cryptography>=48` (it required `>=42`). Python 3.10+ is
>   unchanged.
> - **Embed the account's new ML-DSA-87 public key.** Read it from `GET .../signing-keys`
>   (`client.accounts.signing_key_set()`, `algorithm: "ml_dsa_87"`, or the account's
>   `mlDsa87PublicKey` attribute) and compile it into your build; it is a 2614-byte
>   SubjectPublicKeyInfo, standard base64. Old Ed25519/RSA/P-256 keys no longer verify anything.
> - **Files and proofs issued before 0.6.0 no longer verify.** That covers every `.lic` and machine
>   file whose `alg` is not `base64+ml-dsa-87` or `aes-256-gcm+ml-dsa-87`, and every `v1x0` or
>   `v2.` offline proof. Check out fresh files and generate fresh proofs.
> - **Each format is signed under its own context string** (`tamga/license-file/v1`,
>   `tamga/machine-file/v1`, `tamga/offline-proof/v3`, `tamga/validation-response/v1`). The SDK
>   picks it from the API you call, so nothing changes for a caller of `LicenseFile`,
>   `MachineFile`, `verify_offline_proof_v3` or `ResponseSigning`; a direct caller of
>   `tamga.crypto.ml_dsa_verify` must pass `context=`.
> - **Signed validation replies travel in the body.** With `ResponseSigning` the server answers a
>   2xx with a `{"meta":{"signed":{...}}}` envelope instead of `Signature`/`Signature-Input`
>   headers. The SDK verifies it and hands you the decoded inner body, so the parsed result is the
>   same; a proxy that rewrote the envelope now causes a signature failure.
> - **Policy `scheme` is `ML_DSA_87_SIGN` or null (null means the same).** Anything else is a
>   `422 SCHEME_NOT_SUPPORTED` from the server; reading a policy never raises on a scheme string
>   this SDK does not know.
> - **Renamed or removed API:** `verify_offline_proof_v2` / `VerifiedProofV2` are now
>   `verify_offline_proof_v3` / `VerifiedProofV3`; `ProofResult` carries `raw` (the `v3.` string)
>   and `verify(key_set, ...)`, with no `proof_v2` and no v1x0 `signature`; `SigningKey.ed25519` /
>   `is_ed25519` are `SigningKey.ml_dsa_87` / `is_ml_dsa_87`; `ED25519_ALGORITHM` /
>   `ED25519_PUBLIC_KEY_LENGTH` are `ML_DSA_87_ALGORITHM` / `ML_DSA_87_PUBLIC_KEY_LENGTH`;
>   `tamga.crypto.ed25519_verify`, `verify_p256`, `verify_pkcs1v15` and `verify_pss` are replaced
>   by `ml_dsa_verify`; `build_proof_payload`, `SigningKeyNotPublishedError`,
>   `SigningKeyNotApplicableError`, `UNBACKFILLED_ACCOUNT_KEY_ID` and the RSA/Ed25519/P-256
>   `LicenseScheme` members are gone. Public keys passed to `verify(...)` are the 2614-byte SPKI
>   DER, not a raw 32-byte Ed25519 key.
> - **`UnknownSigningKeyError` is removed.** A file or proof that no key in your set verifies is now
>   always `InvalidSignature`, whose message lists the `kid` of every key tried. The SDK used to
>   read the file's own `kid` claim to tell a stale set from a forgery, but that claim is
>   unauthenticated, so it no longer decides anything; replace `except UnknownSigningKeyError`
>   with the `InvalidSignature` handler.
> - **A crypto backend that cannot load ML-DSA-87 raises `UnsupportedBackendError`**
>   (`tamga.crypto`, a `RuntimeError`) instead of looking like a bad signature or a missing key.
> - **Signed validation replies verify only under a live key:** `status` exactly `"active"` and no
>   `retired` value (`SigningKey.is_live`). A retired key, or a fetched key with an unknown or
>   missing status, never verifies a reply; files and proofs still accept every key in the set.
>   Keys pinned with `SigningKeySet.from_public_keys` are live.

## Install

```bash
pip install tamga-sdk
```

Requires Python 3.10+ (Python 3.9 support was dropped in 1.3.0; it reached end of life in October 2025).
The distribution is named `tamga-sdk` (the bare `tamga` name on PyPI belongs to an unrelated logging
library); the **importable package is `tamga`**:

```python
import tamga
```

**Supported versions:** CPython 3.10, 3.11, 3.12 and 3.13 (the CI matrix). Python 3.10 itself reached
end of life in October 2026 and still works; this SDK has not raised its floor again, and a future
floor change will be announced in the release notes.

## Quickstart

```python
from uuid import UUID

from tamga import TamgaClient, TamgaConfig
from tamga.transport import LicenseAuth

config = TamgaConfig(
    account_id="your-account-id",
    host="api.tamga.sh",
    default_auth=LicenseAuth(key="YOUR-LICENSE-KEY"),
    # Your product. One account can run several, and a licence of another one must not validate.
    product_id=UUID("018f2f3a-0000-7000-8000-0000000000d1"),
)

with TamgaClient(config) as client:
    result = client.licenses.validate_by_key("YOUR-LICENSE-KEY")

    if result.meta.valid:
        print("License is valid:", result.meta.code.value)
    else:
        print("License is not valid:", result.meta.code.value, result.meta.detail)
```

`result.meta.code` is a `ValidationCode` enum member (`VALID`, `EXPIRED`, `SUSPENDED`,
`TOO_MANY_MACHINES`, …). An unrecognized code from a newer server deserializes to
`ValidationCode.UNKNOWN` instead of raising.

Runnable end-to-end scripts live in [`examples/`](examples/):

- [`validate_license.py`](examples/validate_license.py) — validate by key, by ID with a scope, and
  the lightweight quick-validate `GET`.
- [`checkout_and_verify.py`](examples/checkout_and_verify.py) — offline `.lic` checkout, plain and
  encrypted, through the full verify pipeline.
- [`machine_activation_flow.py`](examples/machine_activation_flow.py) — create machine → validate
  → roll back on over-limit.
- [`heartbeat_scheduler.py`](examples/heartbeat_scheduler.py) — machine (window read from the
  policy, 600s only as a fallback) vs. process (30s window) heartbeat scheduling side by side,
  including disposing of the process row afterwards.
- [`offline_proof.py`](examples/offline_proof.py) — air-gapped machine proof generation and
  verification.

## Secure integration checklist

A signature proves a file or reply came from *an* account's key. One account runs every product
on **one** signing key set, so a licence file of your customer's other product verifies in yours,
and a validation answered by anything on the network path says whatever it likes. Do all six:

1. **Embed the public key set in your build. Never fetch it at run time.** `GET /signing-keys`
   needs `account.read`, which licence keys do not have, and a set fetched on the customer's
   machine is only as trustworthy as whoever answered the request (see
   [Trust anchor](#trust-anchor-keys-compiled-into-the-build) below).
2. **Verify files with `verify_license_and_machine`**, with `expected_product_id` and
   `require_encrypted=True`, and a trusted clock. Add `require_expiry=True` too, unless your app
   deliberately supports perpetual licences offline: the server applies **no** default `ttl` and
   caps `exp` at the licence's own expiry, so a perpetual licence checked out without a `ttl`
   yields a file that never expires — which is exactly right for a site that must keep running
   without reaching Tamga, and exactly wrong for a subscription you want to bound.
3. **Pin the client to your product**: `TamgaConfig.product_id`. Validation and activation then
   send `scope.product` *and* check the reply client-side (a reply whose `product_id` is absent
   *or* different is refused), so a server that drops `scope` (an older one does) cannot make
   another product's licence validate. Use `validate_by_id` / `validate_by_key`, **not**
   `quick_validate`: its flat reply carries no `product_id`, so it cannot be product-bound.
4. **Verify validation replies**: `response_signing=ResponseSigning(key_set, require=True)`. The
   signature also covers the request body you sent, so a relay cannot strip `scope.fingerprint`
   / `entitlements` from your request and forward the server's VALID for the unscoped call.
5. **Gate features on the signed `entitlements` list or signed `metadata`**, never on
   entitlements found under `included`, which are unsigned.
6. **Use offline proofs (`v3.`)** with a fresh random nonce in `dataset` and a `max_age`.

```python
import secrets
import time
from uuid import UUID

from tamga import TamgaClient, TamgaConfig
from tamga.checkout import (
    LicenseVerifyOptions,
    OfflineVerificationError,
    SigningKeySet,
    verify_license_and_machine,
)
from tamga.proof import verify_offline_proof_v3
from tamga.response_signing import ResponseSigning
from tamga.transport import LicenseAuth

# 1. Compiled into the build. Keep retired keys; ship a new key in a release BEFORE rotating.
KEY_SET = SigningKeySet.from_public_keys(
    ["CURRENT+ACCOUNT+ML+DSA+87+SPKI+BASE64=", "PREVIOUS+ACCOUNT+ML+DSA+87+SPKI+BASE64="]
)
PRODUCT_ID = UUID("018f2f3a-0000-7000-8000-0000000000d1")  # YOUR product

# 3 + 4. Product-pinned client with signed validation replies required.
config = TamgaConfig(
    account_id="your-account-id",
    host="api.tamga.sh",
    default_auth=LicenseAuth(key="YOUR-LICENSE-KEY"),
    product_id=PRODUCT_ID,
    response_signing=ResponseSigning(key_set=KEY_SET, require=True),
)


def trusted_now() -> int:
    """Replace with a time source the user cannot wind back (a server timestamp, a TPM...)."""
    return int(time.time())


def open_licence(license_pem: str, machine_pem: str, license_key: str, fingerprint: str):
    """2 + 5. Verify both files together and read only signed fields."""
    options = LicenseVerifyOptions(
        expected_product_id=PRODUCT_ID,
        require_encrypted=True,
        require_expiry=True,  # drop only if you deliberately support perpetual offline licences
        required_entitlements=["export"],  # signed list; fails closed on an older server
    )
    try:
        verified = verify_license_and_machine(
            license_pem, machine_pem, license_key, fingerprint, KEY_SET, options, now=trusted_now()
        )
    except OfflineVerificationError as exc:
        # Authentic but not acceptable: wrong product, suspended, expired, missing entitlement...
        # `exc.code` is the stable name, e.g. "PRODUCT_MISMATCH". Subclasses carrying a verified
        # licence (`LicenseExpired`, `LicenseSuspended`) expose it as `exc.license`.
        raise
    return verified.license.license  # a LicenseResource: .product_id, .max_machines, .entitlements


def check_proof(client: TamgaClient, machine_id: UUID, account_id: UUID, fingerprint: str):
    """6. Challenge with a nonce, then accept only a fresh proof that echoes it."""
    nonce = {"nonce": secrets.token_urlsafe(24)}
    proof = client.machines.generate_offline_proof(machine_id, nonce)
    return verify_offline_proof_v3(
        proof.raw,
        KEY_SET,
        account_id=account_id,
        machine_id=machine_id,
        fingerprint=fingerprint,
        max_age=300,
        product_id=PRODUCT_ID,
        dataset=nonce,
        now=trusted_now(),
    )
```

`generate_offline_proof` needs a privileged token (a licence key gets `403`), so run it in your
backend and hand the proof string to the verifier. Everything else in the example runs inside the
customer's application with a licence key.

### Trust anchor: keys compiled into the build

- A key set fetched at run time (`client.accounts.signing_key_set()` / `list_signing_keys()`) is
  only trustworthy **in a backend the vendor controls**.
- An application installed on a customer's machine or site must verify **only** against keys
  compiled into its build, and must **never merge fetched keys into that set**. Merging lets a
  rogue host, a TLS-intercepting proxy or an edited config inject the attacker's own key and sign
  any licence.
- Rotation is handled by shipping the new public key in a release *before* rotating, and keeping
  retired keys in the set.
- When no pinned key verifies a file, a client app does **not** fetch the set again and merge it:
  if the vendor may have rotated, it asks the user to update the application. (Re-fetching is fine
  in a vendor backend.)

## Auth transports

Four of the server's five transports are modeled (`src/tamga/transport.py::apply_auth`).
Session-cookie auth is browser/portal-only — it requires a matching `Origin` header and is
deliberately out of scope for a non-browser SDK.

```python
from tamga import TamgaConfig
from tamga.transport import BasicAuth, BearerAuth, LicenseAuth, QueryParamAuth

# 1. Bearer token
TamgaConfig(account_id="...", host="api.tamga.sh", default_auth=BearerAuth(token="tok-..."))

# 2. HTTP Basic — three sub-forms
TamgaConfig(
    account_id="...",
    host="api.tamga.sh",
    default_auth=BasicAuth(email="you@example.com", password="..."),
)
TamgaConfig(account_id="...", host="api.tamga.sh", default_auth=BasicAuth(token="tok-..."))
TamgaConfig(account_id="...", host="api.tamga.sh", default_auth=BasicAuth(license_key="..."))

# 3. License key — the primary transport for embedded/client apps
TamgaConfig(account_id="...", host="api.tamga.sh", default_auth=LicenseAuth(key="YOUR-KEY"))

# 4. Query parameter
TamgaConfig(account_id="...", host="api.tamga.sh", default_auth=QueryParamAuth(value="tok-..."))
```

Every issued token carries a `tok-` prefix regardless of its documented type — treat tokens as
opaque strings and do not build prefix-based type detection.

`licenses.validate_by_key(key)` falls back to `Authorization: License <key>` for the key being
validated when no `default_auth` is configured, since it already holds the credential
(`src/tamga/client.py::LicensesClient.validate_by_key`).

**License-key auth must be enabled on the policy.** `Authorization: License <key>` (and the
`license:<key>` Basic sub-form) is only accepted when the license's policy sets
`authentication_strategy` to `"LICENSE"` or `"MIXED"`. That column defaults to `"TOKEN"`, and
`"NONE"` behaves the same way at the auth gate — under either the server answers
`401 LICENSE_NOT_ALLOWED`, raised as `tamga.errors.LicenseNotAllowedError`. That is a
configuration precondition to fix on the policy, not a transient failure: retrying the same key
never succeeds, and it does not mean the key is wrong. Separately, a policy with
`expiration_strategy: "REVOKE_ACCESS"` stops an expired license from authenticating at all
(`401 LICENSE_EXPIRED`); the other three expiration strategies still authenticate it and report
expiry through the validation result instead.

The host may be given with an explicit `http://` scheme for a self-hosted or local deployment —
it is preserved, not silently upgraded. A bare host defaults to `https`.

## Activating a machine and keeping it alive

```python
from tamga.client import HeartbeatScheduler

with TamgaClient(config) as client:
    # Idempotent: a repeat activation of the same fingerprint returns the
    # machine that already exists instead of raising `409 FINGERPRINT_TAKEN`.
    machine = client.machines.activate_machine_idempotent(license_id, fingerprint)

    # Size the ping interval from the policy that actually sets the window.
    # 600s is only what the server falls back to when `heartbeat_duration` is
    # unset — a 120s policy needs a 40s ping, not the 200s default.
    policy = client.licenses.get_policy(license_id)
    HeartbeatScheduler.for_policy(client.machines, machine.id, policy).run_forever()
```

Read the policy through `licenses.get_policy(license_id)`, not `policies.get(policy_id)`: the
former is gated on `license.read`, which a license key holds; the latter on `policy.read`, which
it does not, so it answers `403` under license-key auth.

Both schedulers also accept an `interval` directly, and **that value is not honoured verbatim
below one second**: a non-positive one becomes the scheduler's recommended default (200s machine,
10s process) and a positive sub-second one is raised to `MIN_HEARTBEAT_INTERVAL`, so
`timedelta(milliseconds=500)` pings once a second. Nothing raises. That is a busy-loop guard
rather than a rounding convenience — `time.sleep` *honours* a sub-second request, so an
unguarded `timedelta(microseconds=1)` is not a fast heartbeat but roughly 163,000
`ping-heartbeat` requests a second, each individually valid and correctly authenticated. The
floor costs nothing a policy can ask for, since `heartbeat_duration` is an integer-**seconds**
column and the server judges liveness on truncated whole seconds — a machine first reads `DEAD`
at `window_secs + 1`, so even a 1s window has two seconds of slack at a 1s ping. What it does
cost is loss tolerance on windows under 3s; the full table is in `tests/test_policy_read.py`.

`machines.get(machine_id)` is the read path where `heartbeat_status` is a genuine staleness
verdict — the ping/reset/create routes each derive the status from a timestamp they just wrote, so
they can never report `DEAD`. `DEAD` still never means the row was culled; only a `404` from the
ping does.

A process is the mirror image, because nothing on the server reaps process rows:

```python
from tamga.client import ProcessHeartbeatScheduler

with TamgaClient(config) as client:
    process = client.processes.create(machine.id, pid=str(os.getpid()))
    # `dispose` on exit stops the loop *and* deletes the row, freeing its slot
    # against `policy.max_processes` — `stop()` alone would leak it.
    with ProcessHeartbeatScheduler(client.processes, process.id) as scheduler:
        scheduler.run_forever()
```

## Licensing in containers

A container has no stable hardware to fingerprint. Give each installation its own identity and keep
it on a volume that outlives the container (not in the image):

```python
from tamga import InstallationIdentity
from tamga.client import HeartbeatScheduler

identity = InstallationIdentity.from_file("/var/lib/myapp/installation.json")
machine = client.machines.activate_machine(license_id, identity.fingerprint())

HeartbeatScheduler.for_policy(
    client.machines,
    machine.id,
    policy,
    identity=identity,
    on_sequence_status=lambda status, m: log.warning("heartbeat sequence %s", status),
    on_sequence_error=lambda error: log.error("identity not persisted: %s", error),
).run_forever()
```

Instead of a file, pass `InstallationIdentity(storage)` anything with `load() -> bytes | None` and
`store(data)` and `lock()`, such as a database row. Do not share one record with an
`OfflineActivator`.

- **Heartbeat sequence.** Each ping sends the stored value and a per-process random number, and
  saves the server's next value before returning. If the identity cannot be read and
  `on_sequence_error` is set, the scheduler sends a heartbeat without the sequence and reports the
  error.
- **Clone detection.** A new per-process number alone is not a clone signal. A clone is detected by
  sequence conflicts: a value presented again, or an older one, by a process other than the one
  that advanced it (`DUPLICATE`, `REGRESSED`). The first conflict marks the machine `SUSPECTED`,
  sustained conflicts `CONFIRMED`; `SUSPECTED` clears by itself after the policy's grace period. A
  restored backup can look like a copy. A licence-key delete of a `CONFIRMED` machine is refused
  with `409 CLONE_STATUS_LOCKED`.
- **Several processes and replicas.** Gunicorn or uwsgi workers, threads and a CLI beside a daemon
  may share one identity, but only through shared storage with a working cross-process lock, held
  from reading the value until the next one is saved. `from_file` does this with a lock file (local
  file systems only); your own storage must implement `lock()` across processes, for example with a
  database advisory lock. Replicas with separate storage are separate machines and seats. Copies of
  one record that do not share a lock conflict.
- **Stateless workloads** have nowhere to keep an identity, and every start would take a new seat.
  Use a lease instead: license the deployment once (a vendor-chosen fingerprint, or floating
  processes with `ProcessHeartbeatScheduler`, disposed on shutdown) rather than each container.
- **Environments** (EE): `TamgaConfig(environment="staging")` sends `Tamga-Environment`.

The live integration tests (`tests/test_live.py`) need a running server. They run only when
`TAMGA_TEST_URL`, `TAMGA_TEST_ACCOUNT` and `TAMGA_TEST_LICENSE_KEY` are set, and take a seat for the
duration of the run (deleting a used machine with a licence key counts as a seat transfer).

## Machine fingerprints

A machine is registered under one opaque string, its fingerprint. The server stores it as
`fingerprint TEXT NOT NULL`, unique per licence, with no normalisation, so the SDK offers two ways
to produce it. Pick one per product and stay with it.

### Hardware fingerprints (`detect`)

```python
from uuid import UUID

from tamga.fingerprint import NoUsableSourceError, detect

try:
    # The Tamga account UUID namespaces the result: the same machine gets the same fingerprint
    # across one vendor's products, and a different one for every other vendor.
    found = detect(UUID("018f2f3a-0000-7000-8000-000000000001"))
except NoUsableSourceError as error:
    print(error)  # lists every source that was tried and why it failed; never a raw value
else:
    machine = client.machines.activate_machine(license_id, found)
    print(found)  # HardwareFingerprint(source='boot-disk-serial', strength='hardware')
```

With a configured client, `client.detect_fingerprint()` takes the namespace from
`TamgaConfig.account_id`. If that is a slug rather than a UUID, pass the UUID explicitly:
`client.detect_fingerprint(account_id=...)`. A slug is refused on purpose, because one app using the
slug and another the UUID would split one machine into two seats.

`activate_machine` (and `activate_machine_idempotent`) accept the result directly and write
`metadata.fingerprint = {"scheme", "source", "strength"}` next to your own metadata, so the server
can flag a fingerprint weaker than a policy asks for. That key is reserved: passing your own
`metadata["fingerprint"]` raises `ReservedMetadataKeyError`.

One source is used per fingerprint, never a hash of several, so a harmless hardware change does not
cost a seat. Nothing here runs a process (no `wmic`, `ioreg`, `dmidecode`), and no raw serial, UUID
or MAC address is logged, stored or sent. What does leave the machine is the namespaced SHA-256
(the fingerprint) and, in the activation `metadata`, the source label and strength (for example
`boot-disk-serial`, `hardware`). Standard library only (`ctypes`, `winreg`), so the wheel stays pure
Python. Raw bytes read into `ctypes` buffers are zeroed once copied; the copies are immutable
Python `bytes`, which the interpreter cannot wipe, so they live until they have been hashed.

| Source label | Strength | Windows | macOS | Linux |
|---|---|---|---|---|
| `smbios-system-uuid` | `hardware` | default | | only if pinned |
| `smbios-serial` | `hardware` | default | default | only if pinned |
| `platform-uuid` | `hardware` | | default | |
| `boot-disk-serial` | `hardware` | default | | default |
| `permanent-mac` | `hardware-weak` | default | | default |
| `os-machine-id` | `os-install` | opt-in | none | opt-in |

The default order, first usable source wins:

- Windows: `smbios-system-uuid`, `smbios-serial`, `boot-disk-serial`, `permanent-mac`
- macOS: `platform-uuid`, `smbios-serial`
- Linux: `boot-disk-serial`, `permanent-mac`

`permanent-mac` is `hardware-weak` by design. On Windows, virtual Ethernet adapters (Hyper-V,
VMware, TAP) report the same adapter type as real ones and **may be selected**; pin a stronger
source where you have one.

The default sources were chosen because the research behind them found them readable without
administrator or root rights: Windows device queries open the disk and volume with access 0, the
SMBIOS table and adapter list are plain API calls, and macOS IOKit needs no root. That was not
measured on a non-administrator Windows account (GitHub's Windows runners run as an administrator),
so treat it as research, not a guarantee. On Linux the SMBIOS UUID file is readable by root only,
which is why it is pin-only: an unprivileged process in a virtual machine may find only a MAC
address, and some hypervisors give disks no serial. That surfaces as `strength == "hardware-weak"`
or as `NoUsableSourceError`, never as a silent fallback.

**Pin a source.** `sources=[...]` replaces the default order; only the listed sources are tried.
The pin is validated before anything is read, and a bad one raises `InvalidOptionsError`: an empty
list, a repeated label, a label that is not one of the six above, or `os-machine-id` without
`allow_os_install_ids=True` (a saved `os-machine-id` label needs the opt-in again). A valid label
that does not exist on this platform, such as `platform-uuid` on Linux, is not an error: it is tried
and reported as `not-on-this-platform`.

```python
from tamga.fingerprint import Source, detect

found = detect(account, sources=[Source.SMBIOS_SYSTEM_UUID])  # a root Linux service
```

A root Linux service should pin `smbios-system-uuid`: the default order never reads SMBIOS on Linux,
so a root run and a user run produce the same fingerprint.

Recommended practice: store the result's `source` label in your app's configuration on first
activation, and detect with `sources=[saved_label]` from then on. That prevents a later source
switch (a disk that gains a serial, for example) and does not weaken clone resistance, because the
value is re-read from the hardware every time.

**OS-install ids are refused by default.** `/etc/machine-id` and the Windows `MachineGuid` are
copied along with a disk image, so a clone would share the original's fingerprint and its seat.
`detect(account, allow_os_install_ids=True)` opts in; the result then says `os-install`.

On platforms with no hardware source at all (other operating systems, and iOS or Android without
the opt-in), nothing is tried: `NoUsableSourceError.attempts` is empty and the message says
`not-on-this-platform`.

**Containers, Kubernetes, auto-scaling, CI, per-user licensing.** Hardware detection identifies
one physical or virtual machine. Anything that is not one long-lived machine needs a custom
fingerprint (below) built from an identity your product controls:

- *Containers and Kubernetes:* a container has no disk serial and sees no useful hardware, and one
  node's SMBIOS is shared by every pod on it, so detection fails there by design. Use a deployment
  id (a stable name you assign to the deployment), not anything an image carries.
- *Auto-scaling:* instances appear and disappear. Fingerprinting each instance would take a new seat
  per instance and strand the old ones. Fingerprint the pool or deployment, or give each instance
  slot a stable number, and size the licence's machine limit accordingly.
- *CI:* an ephemeral runner starts from a cloned image, so an image-derived fingerprint repeats on
  every job and a hardware one changes on every job. Use a fingerprint built from the CI project or
  pipeline id, not from the runner.
- *Per-user licensing:* hardware says which machine, not which person. Build the fingerprint from
  the user id (`machine_fingerprint({"user": user_id})`) so one user holds one seat on every machine.

**Offline caveat.** A cached `.mach` file lets a cloned machine keep running offline until its
`exp`. Check files out with a bounded `ttl` (for example 7 to 30 days).

**Blocking call.** `detect()` reads files and the OS, takes a few milliseconds and is synchronous.
Run it off the event loop in async code:

```python
found = await asyncio.to_thread(detect, account)
```

### Adopting detection on an existing installed base

Nothing here changes a fingerprint that is already registered. The one way to break an existing
activation is to start sending a **different value** for a machine that is already activated: the
server then sees a new machine, takes a second seat, and `MACHINE_LIMIT_EXCEEDED` follows on a full
licence.

1. **Existing installs keep their stored fingerprint.** Do not replace it with `detect()` output on
   upgrade. Persist the fingerprint you activated with, and reuse it.
2. **Use `detect()` for new activations only.** Existing activations are unaffected by definition.
3. **If you must migrate an installed base** (for example to close the cloning hole for machines
   already in the field), activate the new fingerprint first and delete the old machine after it
   succeeds, so the licence never drops to zero seats. This briefly needs one free seat: raise the
   overage allowance or release a seat beforehand.
4. **The SDK never rewrites or "upgrades" a fingerprint silently, and `detect()` never reads a
   stored one.** The fingerprint is always your explicit input.

Passing a plain string to `activate_machine` keeps working. It now also records
`metadata.fingerprint = {"scheme": "custom"}` and refuses a `metadata` of your own that already holds
the key `fingerprint` (`ReservedMetadataKeyError`, raised before any request is made).

### Reading how the server rated a fingerprint

The server records the descriptor above on the machine and rates it **itself**, from the source
label alone, so a patched client cannot talk its way up. Read it back:

```python
from tamga.models.machine import FingerprintStrength

machine = client.machines.get(machine_id)
# "tamga-hw-v1" / "custom" / None, then the source label, then the server's rating.
print(machine.fingerprint_scheme, machine.fingerprint_source, machine.fingerprint_strength.value)
if machine.fingerprint_below_minimum:
    # The policy asked for a stronger fingerprint than this machine has. Warn-only:
    # the machine is still activated and validates.
    ...

# The weak machines of one licence, whatever their policy says (sent as one
# comma-separated filter[fingerprint_strength]; an empty list sends nothing).
weak = client.machines.list(
    license_id=license_id,
    fingerprint_strengths=[
        FingerprintStrength.HARDWARE_WEAK,
        FingerprintStrength.OS_INSTALL,
        FingerprintStrength.CUSTOM,
        FingerprintStrength.UNREPORTED,
    ],
)
```

`FingerprintStrength` is `HARDWARE`, `HARDWARE_WEAK`, `OS_INSTALL`, `CUSTOM` or `UNREPORTED`. A level
a newer server adds decodes to a member whose `value` is the raw string and whose `is_known` is
`False`, so it never makes a machine undecodable. A policy's weakest accepted level is
`PolicyResource.fingerprint_min_strength` (`None` = no minimum). Machines created before the server
tracked this, and every response from an older server, read as `UNREPORTED` with no scheme and no
source. A signed `.mach` file carries the same four attributes when the server that issued it knew
them.

### Custom fingerprints (`machine_fingerprint`)

When your product has its own notion of a machine, canonicalise the components you chose:

```python
from tamga import machine_fingerprint

# "deployment" is whatever your product says identifies one installation. Do NOT use an
# OS-install id such as /etc/machine-id or the Windows MachineGuid here: a copied disk image
# carries it along, so a clone would get the same fingerprint and share the original's seat.
fp = machine_fingerprint({"deployment": deployment_id})
machine = client.machines.activate_machine(license_id, fp)  # records {"scheme": "custom"}
```

`machine_fingerprint` is a pure function: it reads no hardware, no environment and no files.

What it guarantees:

| Property | Meaning |
|---|---|
| Order-independent | `{"a": …, "b": …}` and `{"b": …, "a": …}` agree. |
| Whitespace-trimmed | A value with a trailing newline — the usual result of reading a file — agrees with one without. |
| Case-preserving | Case is **not** folded; lowercasing a base64 or hex identifier would corrupt it. |
| Stable across SDKs | All eight Tamga SDKs implement the same rule against the same shared test vectors. |

Values are **not** Unicode-normalised. If your components can arrive in more than one normal form,
normalise them before calling — the rule is left out so that all eight ports can implement it
identically, since NFC is not freely available in every one of their languages.

Invalid components raise `FingerprintComponentError` (a `ValueError`) rather than being repaired:
a repeated label, an empty label, a non-ASCII label, or a control character in a value. Repairing
any of those would map two genuinely different inputs onto one seat.

## Entitlements and metered usage

Any entitlement is either a `"flag"` (a boolean grant — the only kind that existed before this)
or a `"meter"` — a named, per-license counter with its own cap. Multiple meters can coexist on one
license (e.g. `"requests"` and `"exports"` tracked independently).

```python
with TamgaClient(config) as client:
    entitlement = client.entitlements.get(license_id, entitlement_id)
    print(entitlement.kind)  # "flag" or "meter"
    print(entitlement.max_value)  # effective cap, or None = unlimited (meaningless for "flag")
    print(entitlement.current_value)  # running count, meaningless for "flag"
```

`current_value` being `0` does not necessarily mean "never used" — it also means "only inherited
through the license's policy, never directly attached", since only a direct attachment carries a
counter row. Check `inherited` to tell the two apart.

Incrementing, decrementing, and resetting a meter mirror the machine heartbeat actions — one call,
no manual re-fetch to see the fresh value:

```python
with TamgaClient(config) as client:
    entitlement = client.entitlements.increment_entitlement_usage(license_id, entitlement_id)
    print(entitlement.current_value)

    # Optional explicit amount; omitted defaults to 1 server-side.
    client.entitlements.increment_entitlement_usage(license_id, entitlement_id, increment=5)
    client.entitlements.decrement_entitlement_usage(license_id, entitlement_id, decrement=2)
    client.entitlements.reset_entitlement_usage(license_id, entitlement_id)
```

All three require the entitlement to be **directly** attached to this license — one only inherited
via the policy has no counter row to update and raises `tamga.errors.NotFoundError`. Incrementing
past `max_value` raises `tamga.errors.MeterLimitExceededError` (`422 METER_LIMIT_EXCEEDED`), which
carries the offending `entitlement_id`:

```python
from tamga.errors import MeterLimitExceededError

try:
    client.entitlements.increment_entitlement_usage(license_id, entitlement_id, increment=1000)
except MeterLimitExceededError as exc:
    print(f"entitlement {exc.entitlement_id} is at its cap")
```

This replaces the retired global `uses`/`max_uses` counter and its `TOO_MANY_USES` validation
code — metering is now per-entitlement rather than one license-wide count.

## Checking for updates

```python
with TamgaClient(config) as client:
    release = client.releases.check_for_upgrade(
        product_id=product_id,
        platform="darwin",
        filetype="dmg",
        version=__version__,  # plain semver: a "v" prefix is 422 INVALID_VERSION
        constraint=">=1.0.0",  # without it only patch releases are offered
    )

if release is None:
    # NOT "you are up to date". The server answers `204 No Content` both when
    # nothing newer exists and when something newer exists that this license is
    # not entitled to, deliberately, so that a denial cannot leak the latter.
    print("No update is available to you.")
else:
    print("Update available:", release.version)
```

With no `constraint` the server offers **patch releases only** (`~x.y.z` of the version you send);
pass one, such as `">=1.0.0"`, to be offered minor and major releases. `None` means nothing newer
is available to you.

A container image release is offered with `filetype="oci"`; `platform` is `os[/arch[/variant]]`,
and `package` (the package key) narrows the offer to that package:

```python
release = client.releases.check_for_upgrade(
    product_id=product_id,
    platform="linux/amd64",
    filetype="oci",
    package="api",
    version="1.2.0",
    constraint=">=1.0.0",
)
```

`client.releases.list(product_id=..., channel=..., status=..., page_number=..., page_size=...)`
returns one page of the releases this credential may reach, and `client.releases.get(release_id)`
one of them.

## Downloading a release's artifacts

Once `check_for_upgrade` names a release, `client.artifacts` fetches what it ships.

```python
with TamgaClient(config) as client:
    page = client.artifacts.list(release.id)
    # Choose by platform, arch and status; never take "the first one".
    artifact = next(
        a
        for a in page.items
        if a.platform == "darwin" and a.arch == "arm64" and a.status == "UPLOADED"
    )

    # Presign, then fetch the bytes yourself — best for anything large.
    presigned = client.artifacts.get_download_url(artifact.id, ttl=300)
    print(presigned.redirect_url)

    # Or stream to a file, verified: it appears only if size and checksum match.
    client.artifacts.download_to(artifact.id, "app.bin")

    # Or hold the verified bytes in memory.
    blob = client.artifacts.download(artifact.id)
```

Only artifacts whose `status` reads `"UPLOADED"` have bytes behind them. `checksum` is a SHA-256,
SHA-384 or SHA-512 (hex or base64). `download` and `download_to` (a path or a binary stream) raise
`ArtifactIntegrityError` on a size or checksum mismatch, and also when the artifact has no usable
checksum. A download URL is valid for at most 300 seconds for licence-key and anonymous callers; vendor
and product tokens may ask for up to a week. A path keeps its previous content on failure; a non-seekable stream holds partial data
that you must discard. The check proves the bytes match what the API published, not who published
them.

**Why `download` makes two requests, and why that matters.** The server's download route answers
`303 See Other` pointing at a short-lived presigned URL on a *different host*. An HTTP client that
follows that redirect with the request's `Authorization` header still attached would hand your
licence key to the storage provider. This SDK never lets that happen: it asks for
`?redirect=false` so the server returns the URL in the body instead of redirecting, and its
underlying `httpx.Client` does not follow redirects at all. The storage fetch is then made with no
credential attached — the presigned URL carries its own signature in the query string and needs
nothing else.

Treat a `redirect_url` as a credential with an expiry. Anyone holding it can fetch the bytes until
it lapses, so do not log it or persist it. `ttl` is in seconds and must fall within
`[60, 604800]` (one minute to one week); omitting it gives the server's own default of **300
seconds**, which is short enough that presigning far in advance is usually a mistake.

**A `403` here is not necessarily a permissions problem.** The download action enforces the owning
release's read gate — distribution strategy, suspension, expiry, entitlement — on top of the
`artifact.download` permission, so a closed release's binary is refused even to a caller that
holds it. Note the asymmetry: `list` and `get` check the permission only, so an artifact's
*metadata* stays readable for a release whose *bytes* are not.

Creating, updating, deleting and uploading artifacts are absent by design — those permissions are
not in a licence key's role, so they are console/CI operations needing a privileged token.

## Diagnosing a misconfigured deployment

```python
with TamgaClient(config) as client:
    print(client.health())
```

`GET /v1/health` is the one route outside `/v1/accounts/{account_id}`, and it is exempt both from
the auth gate and from the server's `Host`-header allowlist. So if every other call fails with
`403` and *"The Host header does not match any configured host"* while this one succeeds, the
problem is the server's `TAMGA_ALLOWED_HOSTS` configuration — not the caller's credential. If this
one fails too, the server is unreachable and no credential would have helped.

## Offline verification

`.lic` license files and machine files verify entirely offline once the account's public key is
embedded in your application — no network round-trip per check. **Start from
[`verify_license_and_machine`](#secure-integration-checklist)**; the single-file calls below are
the building blocks it uses.

> ⚠️ A verified signature says the file was issued by *an* account key, not that it is *your
> product's* licence or still in force. Always pass `expected_product_id`
> (`LicenseVerifyOptions`), and set `require_encrypted=True` — a plain `.lic` embeds the licence
> key in readable base64.

```python
import base64

from tamga.checkout import LicenseFile, LicenseVerifyOptions
from tamga.checkout.license_file import LicenseFileExpired

# The account's ML-DSA-87 public key (the 2614-byte SubjectPublicKeyInfo DER, i.e. the
# base64-decoded `mlDsa87PublicKey`), embedded in your application.
ACCOUNT_PUBLIC_KEY = base64.b64decode("ACCOUNT+ML+DSA+87+SPKI+BASE64=")
OPTIONS = LicenseVerifyOptions(expected_product_id=PRODUCT_ID, require_encrypted=True)

with TamgaClient(config) as client:
    checkout = client.licenses.check_out(license_id, ttl=86_400)
    assert not isinstance(checkout, bytes)  # the POST variant returns a LicenseFileResource

    license_file = LicenseFile.parse(checkout.certificate)
    try:
        license_resource = license_file.verify(
            ACCOUNT_PUBLIC_KEY, license_key="YOUR-LICENSE-KEY", options=OPTIONS
        )
    except LicenseFileExpired as exc:
        print("license file expired at unix timestamp", exc.exp)
    else:
        print("verified:", license_resource.id)
```

Pass `as_bytes=True` to use the `GET` variant instead, which returns the raw `.lic` bytes with no
surrounding metadata. Under licence-key auth `check_out` is **encrypted by default** (the server
refuses a plain file to a licence-key bearer with `422 ENCRYPTION_REQUIRED`). Supply the license
key so the AES key can be derived, and use `verify_with_claims` when you want the signed `jti`
(replay detection) or `kid` (key rotation):

```python
encrypted = client.licenses.check_out(license_id, ttl=86_400)  # encrypt=True under a licence key
assert not isinstance(encrypted, bytes)

license_resource, claims = LicenseFile.parse(encrypted.certificate).verify_with_claims(
    ACCOUNT_PUBLIC_KEY, license_key="YOUR-LICENSE-KEY", options=OPTIONS
)
print(claims.iat, claims.exp, claims.jti, claims.kid)
print(license_resource.product_id, license_resource.policy_id, license_resource.max_machines)
```

What `verify` checks after the signature, in this order (`LicenseVerifyOptions`):

| Step | Check | Error (`.code`) |
|---|---|---|
| 2 | `require_encrypted` and the file is plain | `EncryptionRequired` (`ENCRYPTION_REQUIRED`) |
| 5 | plain file embeds a different key than `license_key` (always on, constant time) | `LicenseKeyMismatch` |
| 6 | `expected_product_id` / `expected_policy_ids` | `ProductMismatch` / `PolicyMismatch` |
| 7 | signed `exp` passed (60 s skew) / `require_expiry` and none / `iat` ahead of the clock (always on) | `LicenseFileExpired` / `ExpiryRequired` / `FileNotYetValid` |
| 8 | `enforce_license_state` (**on by default**): suspended, or the licence's own `expiry` + 60 s passed | `LicenseSuspended` / `LicenseExpired` |
| 9 | `required_entitlements` against the signed list, **exact and case-sensitive** (`"Pro"` does not match a signed `"pro"`, although the online scope matching is case-insensitive); an absent list fails closed | `EntitlementsMissing` / `EntitlementsUnavailable` |

Every one is a `ValueError` carrying a stable `.code`. `LicenseSuspended`, `LicenseExpired` and
`LicenseFileExpired` carry the verified licence (`exc.license`, `exc.claims`), so an app with a
grace period can catch them and keep reading the signed limits — they are raised only after steps
1–6 passed, so an expired or suspended file of *another* product or policy is a `ProductMismatch` /
`PolicyMismatch`, never an error that hands you a foreign licence. Errors from steps 1–6 never
expose the licence or claims. The verified `LicenseResource` has typed `product_id`, `policy_id`, `owner_id`,
`group_id`, `environment_id`, `max_*` and `entitlements`, and `.raw` — the whole signed payload —
so a field added to it later is never lost.

> ⚠️ **`alg` is a closed set.** It must be exactly `base64+ml-dsa-87` or
> `aes-256-gcm+ml-dsa-87`; every other value — including each form older servers issued — is
> rejected with a `ValueError` and **there is no fallback
> path** (`src/tamga/checkout/license_file.py::LicenseFile.parse`). `alg` sits outside the signature,
> so it is matched exactly *before* any verification and never used to choose an algorithm.

Machine files use the same `{enc, sig, alg}` envelope and the same single signing scheme.
`MachineFile.verify` still takes the license's own `scheme` for call-site compatibility, but only to
check it: `None` or `ML_DSA_87_SIGN` is accepted and anything else raises
`SchemeNotSupportedError` (`src/tamga/checkout/machine_file.py::MachineFile.verify`).

```python
from tamga.checkout import MachineFile
from tamga.checkout.machine_file import MachineFileExpired
from tamga.models.policy import LicenseScheme

machine_file = MachineFile.parse(certificate)
try:
    machine, claims = machine_file.verify_with_claims(
        ACCOUNT_PUBLIC_KEY,
        LicenseScheme.ML_DSA_87_SIGN,  # the license's own `scheme` (or None); only checked
        license_key="YOUR-LICENSE-KEY",  # encrypted files
        fingerprint=THIS_MACHINE_FINGERPRINT,  # decrypts an encrypted file; compared on a plain one
    )
except MachineFileExpired as exc:
    ...  # authentic but lapsed -> check out a fresh one; `exc.exp` says when
print(machine.heartbeat_status, claims.jti, claims.kid)
```

Machine files:

- **`alg` is the same closed set** — `base64+ml-dsa-87` or
  `aes-256-gcm+ml-dsa-87`. Anything else is rejected at `parse` time with no fallback.
- **A fingerprint you pass is always compared** with the signed one, plain file or encrypted
  (`FingerprintMismatch`). A plain `.mach` otherwise copies to any number of machines.
  `MachineVerifyOptions` adds `require_encrypted`, `require_expiry`, `expected_license_id` and
  `expected_policy_ids`; the machine file carries **no** `product_id`, so bind its product through
  its `.lic` — which is what `verify_license_and_machine` does. The verified `MachineResource`
  carries `license_id`, `policy_id`, `owner_id`, `group_id`, `environment_id` and `.raw`. The first
  two are **required at every entry point** (`verify`, `verify_with_claims`, `verify_with_key_set`,
  `verify_license_and_machine`): absent is a payload error, never a pass. The server has signed
  them into machine files since 2026-09-06, so a machine file issued before that date is now
  refused — check out a fresh one (re-check-out any old cached file).
- **`meta.exp` is enforced**, sharing `CLOCK_SKEW_TOLERANCE_SECONDS` with the `.lic` path and
  raising `MachineFileExpired` — a subclass of `LicenseFileExpired`, so one `except` clause covers
  both file types. `exp` is optional by design: a checkout made without a `ttl` produces a file
  that genuinely never expires. Pass `verify(..., now=<server-supplied timestamp>)` when
  defending against a rewound clock.
- **An encrypted machine file's `enc` is `"<nonce_b64>.<cipher_b64>"`** — two *separately*
  base64-encoded halves, not the single `base64(nonce ‖ ciphertext ‖ tag)` blob a `.lic` uses.
  The signature covers the whole `enc` string, so verification happens before the split.

### Offline proofs

`generate_offline_proof` returns a `ProofResult` whose `raw` is a `v3.<payload>.<signature>` proof
(ML-DSA-87, bound to a time, the licence and its product, and to a verifier-chosen
`dataset` nonce). Verify it with `ProofResult.verify(key_set, max_age=...)` or
`tamga.proof.verify_offline_proof_v3` — see the checklist above; `max_age` is required (pass
`MAX_AGE_UNLIMITED` to say so explicitly). The signature is checked over the payload segment before
it is decoded, under the context `tamga/offline-proof/v3`; it must be exactly 4627 bytes, and the
`v1x0` and `v2.` proofs of older servers are not accepted. Use a fresh random `dataset` per request — a static one such as
`{"checked_at": "startup"}` makes every proof replayable.

### Surviving a signing-key rotation

An account can rotate its ML-DSA-87 signing key. A `.lic` or machine file signed *before* the
rotation is still authentic, but verified against the single current key it fails. Verify against
a **key set** that keeps the retired keys, and it verifies under the key that signed it. The set
must be **compiled into your build** (see
[Trust anchor](#trust-anchor-keys-compiled-into-the-build)):

```python
from cryptography.exceptions import InvalidSignature

from tamga.checkout import LicenseFile, SigningKeySet

# Pinned into the application at build time. Keep the old keys — that is the point.
key_set = SigningKeySet.from_public_keys(
    ["CURRENT+ACCOUNT+ML+DSA+87+SPKI+BASE64=", "PREVIOUS+ACCOUNT+ML+DSA+87+SPKI+BASE64="]
)

try:
    verified = LicenseFile.parse(certificate).verify_with_key_set(
        key_set, license_key="YOUR-LICENSE-KEY", options=OPTIONS
    )
except InvalidSignature as exc:
    # No key in the set verifies it: forged, or signed by a key this build does not hold yet.
    # The message lists the kids that were tried. The file's own `kid` claim is unauthenticated,
    # so the SDK never reads it to tell the two apart. In an installed app, refuse the file (and
    # suggest an update if the vendor may have rotated); do NOT fetch a set at run time and merge
    # it in. (Only a vendor-controlled backend may re-fetch.)
    ...
else:
    print(verified.license.id, verified.claims.jti, verified.key.kid)
    print(verified.raw_payload["meta"])  # the whole signed payload
    if verified.key.is_retired:
        # Authentic, but issued before the last rotation — due a fresh checkout.
        ...
```

`MachineFile.verify_with_key_set(key_set, ...)` is the machine-file counterpart; a machine file
names the same account key by the same `kid`.

Three things worth knowing about `client.accounts.list_signing_keys()` / `signing_key_set()`:

- **It answers `403` under license-key auth**, and must not be used by an installed application
  anyway. The route needs `account.read`, which a license credential does not hold. Fetching and
  merging keys at run time hands the trust anchor to whoever answers the request — a rogue host, a
  TLS-intercepting proxy, an edited config — so installed apps pin their keys at build time. The
  fetch methods exist for **vendor backends and build tooling** (to produce the pinned list).
- **An empty result means a server older than 0.6.0.** Since API 0.6.0 every account publishes its
  active ML-DSA-87 key from creation. Rows whose `algorithm` is not `"ml_dsa_87"` are never used for
  verification.
- **Retired keys are included on purpose.** That is the whole feature: a client holding a file
  signed months ago needs the key that signed it.

A key's id is a pure function of the key — `key_id(spki_der)` is the first eight *bytes* of
`SHA-384` over the key's **SPKI DER bytes** (the base64-decoded `publicKey`, not its text), lowercase
hex. So a caller holding a public key never needs to be told its id;
`SigningKey.ml_dsa_87(public_key)` derives it.


## Offline (air-gapped) activation

For a device that can never reach the Tamga API. `tamga.offline.OfflineActivator` does no
networking: it builds a **request**, the customer carries it to the offline activation page on a
connected machine, and brings the signed **`.tamga` bundle** back. The bundle holds an encrypted
`.lic` and machine file; it is verified at every start.

```python
import base64
import contextlib

from tamga.checkout import SigningKeySet
from tamga.fingerprint import detect
from tamga.offline import (
    OfflineActivator,
    OfflineBundleRevoked,
    OfflineConfig,
    OfflineState,
    RequestKind,
    StateTampered,
)

activator = OfflineActivator(
    OfflineConfig(
        account_id=ACCOUNT_ID,  # lower-case canonical UUIDs
        product_id=PRODUCT_ID,
        license_key=license_key,  # never shown by repr/str, never written anywhere
        fingerprint=detect(ACCOUNT_ID),  # or any stable string
        # Compiled into the build. Keys the account has rotated out go in `retired=`: a bundle
        # signed by one is refused at import but still verifies once installed.
        trusted_keys=SigningKeySet.from_public_keys([PUBLIC_KEY_B64], retired=[OLD_KEY_B64]),
        page_base_url="https://console.example.com",
    )
)

verified = None
# A damaged record (STATE_TAMPERED) or a bundle deactivated here (OFFLINE_BUNDLE_REVOKED) is not
# repaired by status() or verify_installed(): fall through to a new activation, which recovers.
with contextlib.suppress(StateTampered, OfflineBundleRevoked):
    if activator.status().state is OfflineState.INSTALLED:
        verified = activator.verify_installed()  # at every start; raises, never returns False

if verified is None:
    request = activator.create_request(RequestKind.ACTIVATE)  # the same request after a restart
    print(request.url)  # or write request.file_bytes to request.file_name
    # ... the customer opens the page, downloads the bundle and brings it back ...
    verified = activator.import_bundle(open("licence.tamga", encoding="utf-8").read())
```

`examples/offline_activation.py` is the same flow as a runnable script.

- **Renewal and deactivation.** `create_request(RequestKind.RENEW)` asks for a fresh bundle for the
  installed one (a renewal that is not newer, or is for another seat, is `OFFLINE_BUNDLE_OUTDATED`).
  `create_deactivation_receipt()` removes the bundle locally first and returns an `OfflineReceipt`:
  `.request` is what frees the seat on the page (its `file_name` carries a digest of the bundle id,
  so two receipts never overwrite each other) and `.jti` keys `clear_deactivation_receipt(jti)`.
  Receipts are a list (at most 16): keep `pending_receipts()` until the page confirmed each one.
  A receipt the server answers with `404` (the seat is already gone) or with another non-retryable
  `4xx` can never succeed: clear it with `clear_deactivation_receipt(jti)` exactly as after a
  delivery, because every uncleared receipt counts toward the cap of 16 (`OFFLINE_RECEIPT_LIMIT`).
  A receipt says "this device handed the seat back", so importing an `activate` or `renew` bundle
  for the same machine removes that machine's pending receipts in the same locked write as the
  import; receipts of other machines stay.
- **Order of checks.** The envelope signature is checked against the compiled-in key set (only
  `active` keys for an import; pin rotated-out keys with `from_public_keys(..., retired=[...])`) before anything inside is decoded, and every failure up to there is
  the one opaque `OFFLINE_BUNDLE_INVALID`. A bundle already installed is later accepted from any
  key of the set, so a rotation shipped in a later release cannot brick a device.
- **Time.** Verification runs at `max(system clock, highest time seen)`. A system clock behind that
  by more than `rollback_tolerance` (60 to 3600 s, default 300) is `CLOCK_ROLLBACK`. Importing a
  renewal is the documented way out of a clock that was once set far forward. The mark is
  written at most once a minute; if it cannot be written, `verify_installed` fails rather than
  silently stop checking the clock.
- **Cost.** `verify_installed` checks three ML-DSA-87 signatures (the bundle's and the two files')
  and opens three AES-GCM blobs (the state record and the two files) on every call, a few ms
  (hardware-dependent). Cache its result in a hot path.
- **Where the state lives.** `FileStateBackend` in a per-user directory (`default_state_dir`: Linux
  `$XDG_DATA_HOME`/`~/.local/share`, macOS `~/Library/Application Support`, Windows
  `%LOCALAPPDATA%`, then `tamga/<account>/<product>/`), in the file `offline-state-python-v1.bin`
  (each SDK has its own name, `offline-state-<sdk>-v1.bin`, so two SDKs on one host for the same
  account and product never read each other's record; a path or backend you configure yourself is
  unaffected), file mode `0600`, directory `0700`, replaced atomically. There is no default on
  iOS or Android: pass a `state=` backend (on Android the app's no-backup directory). Implement
  the two-method `StateBackend` protocol (plus an optional `lock()` context manager, held around
  every read-modify-write) to keep the sealed record in an OS keychain instead. Every write is
  locked (`flock`/`LockFileEx` on a sibling `offline-state.lock`), so two processes or two
  activators sharing the directory never lose each other's change. A symbolic link at the state
  path is replaced on the next write (so recovery works); a directory, FIFO or socket there is
  never deleted and the write fails naming the path.
- **Recovery.** A damaged state record is `STATE_TAMPERED`, raised by `status()` and
  `verify_installed()` alike (the example above catches it). A new `create_request(ACTIVATE)` starts
  over from an empty record and the server adopts the same machine, so no seat is lost. The time mark,
  the list of deactivated bundles and every outstanding receipt are lost with it, exactly as if the
  file had been deleted. A record that fails to open under the configured licence key or
  fingerprint is indistinguishable from damage, so a mis-set licence key also reads as
  `STATE_TAMPERED` and an activation request recovers from it the same way: check the key first.
- **Receipts do not go stale.** A stored deactivation receipt older than 7 days is re-minted (fresh
  nonce and time, same bundle) when it is shown again, because the server refuses 30-day-old
  requests; so is one dated more than 5 minutes ahead of the trusted time. A pending activation or renewal is never re-minted; it expires after 30 days, and a
  request created more than 5 minutes ahead of the trusted time is treated as not pending.

**Errors and recovery.** Every refusal is an `OfflineVerificationError` (a `ValueError`) with a
stable `.code`; none of these codes is ever sent by the server except where a row says so.

| Code (or error) | Meaning | What to do |
|---|---|---|
| `OFFLINE_REQUEST_EXPIRED` (page or server) | The request is more than 30 days old. | `discard_pending()`, then create a new request. |
| `OFFLINE_REPLAY_EXPIRED` (page or server), or an import that fails because the bundle has already expired (`LicenseFileExpired`) | The request was answered before, but the bundle issued for it has expired. | Call `discard_pending()`, then create a new request. Importing the same bundle again cannot help. |
| `FILE_NOT_YET_VALID` on import | The device clock is more than 60 s behind real time, so a freshly issued bundle looks issued in the future. | Correct the device clock and import again; a replay of the request returns the same bundle. |
| `OFFLINE_RECEIPT_LIMIT` | 16 deactivation receipts are waiting. The installed bundle was left alone. | Deliver and `clear_deactivation_receipt(jti)` the ones the server accepted, and clear the ones it answered `404` or another non-retryable `4xx`. |
| `OFFLINE_REQUEST_TOO_LARGE` (SDK only) | The built request is over 1536 bytes. | Shorten the machine name, hostname, platform or fingerprint. |
| `OFFLINE_CONFIG_INVALID` (SDK only) | A request field or a setting is not acceptable (a refused request never reached the server; the server's own `OFFLINE_REQUEST_INVALID` is a different, wire-side error). | Fix the field the message names. |
| `TRANSFER_LIMIT_EXCEEDED` | `max_transfers_per_year` is reached (offline deactivation on the page, and an online `machines.delete` with a licence key). | The vendor raises the limit or frees the seat in the console. |

**Residual risk, in plain words.** The local state is sealed with a key derived from the licence key
and the machine fingerprint. That makes it tamper-evident to anyone without them and bound to one
machine, but the licence holder has both: they can forge the state, restore an older copy of it, or
move the clock and the file together. This module does not stop a determined licence holder. The
real bounds are server side: the policy's `offline_ttl` (how long a bundle is valid) and the seat and
transfer limits. A keychain backend narrows the "restored an older state file" case; nothing local
closes it.

## Testing your integration

`tamga.testing` is a **test-only** signer. It generates a throwaway ML-DSA-87 key and builds the
artefacts the server would send, signed in the exact server format (pure ML-DSA-87 under each
format's FIPS 204 context string), so your own tests can produce a `.lic` file, a machine file, an
offline proof or a signed validation reply that the SDK's public verifiers accept. Without it you
would have to re-implement the wire format.

> **Warning: test-only.** Never embed a key made by `tamga.testing`, or its public half, in a
> shipped build, and never use it with real data. Whoever trusts such a key trusts every file that
> anyone signs with it. Production code verifies against the keys your account publishes, compiled
> into your build (see [Trust anchor](#trust-anchor-keys-compiled-into-the-build)). Nothing in the
> SDK's verification path imports this module.

```python
import httpx
import pytest
from cryptography.exceptions import InvalidSignature

from tamga import TamgaClient, TamgaConfig
from tamga.checkout import LicenseVerifyOptions, verify_license_and_machine
from tamga.response_signing import ResponseSigning
from tamga.testing import (
    MlDsaTestKey,
    build_license_file,
    build_machine_file,
    build_signed_validation_response,
    build_signing_key_set,
    license_payload,
    validation_response_body,
)
from tamga.transport import LicenseAuth

LICENSE_KEY = "TEST-LICENSE-KEY-0000"
FINGERPRINT = "test-box-1"


@pytest.fixture
def key() -> MlDsaTestKey:
    return MlDsaTestKey.generate()  # or MlDsaTestKey.from_seed(b"\x01" * 32) for a fixed key


def test_my_app_accepts_a_pro_licence(key: MlDsaTestKey) -> None:
    licence = build_license_file(
        key,
        license_payload(key, license_key=LICENSE_KEY, entitlements=["pro"]),
        license_key=LICENSE_KEY,
        encrypted=True,
    )
    machine = build_machine_file(
        key, license_key=LICENSE_KEY, fingerprint=FINGERPRINT, encrypted=True
    )

    verified = verify_license_and_machine(
        licence,
        machine,
        LICENSE_KEY,
        FINGERPRINT,
        build_signing_key_set(key),  # the test key stands in for your compiled-in keys
        LicenseVerifyOptions(require_encrypted=True, required_entitlements=["pro"]),
    )

    assert verified.license.license.attributes["entitlements"] == ["pro"]


def test_my_app_rejects_a_forged_licence(key: MlDsaTestKey) -> None:
    licence = build_license_file(MlDsaTestKey.generate())  # signed by somebody else

    with pytest.raises(InvalidSignature):
        verify_license_and_machine(
            licence, build_machine_file(key), LICENSE_KEY, FINGERPRINT, build_signing_key_set(key)
        )


def test_my_app_with_signed_validation_replies(key: MlDsaTestKey) -> None:
    nonce = "n" * 32

    def handler(request: httpx.Request) -> httpx.Response:
        envelope = build_signed_validation_response(
            key,
            validation_response_body(
                valid=True,
                data={
                    "type": "licenses",
                    "id": "018f2f3a-0000-7000-8000-0000000000b1",
                    "attributes": {"key": LICENSE_KEY},
                },
            ),
            nonce=nonce,
            method=request.method,
            path=request.url.path,
            request_body=request.content,  # the exact bytes the SDK sent
        )
        return httpx.Response(200, content=envelope.encode())

    client = TamgaClient(
        TamgaConfig(
            account_id="018f2f3a-0000-7000-8000-0000000000a1",
            host="api.example.test",
            default_auth=LicenseAuth(LICENSE_KEY),
            response_signing=ResponseSigning(
                build_signing_key_set(key), require=True, nonce_factory=lambda: nonce
            ),
        ),
        transport=httpx.MockTransport(handler),
    )

    assert client.licenses.validate_by_key(LICENSE_KEY).meta.valid
```

What it provides:

- `MlDsaTestKey.generate()` / `MlDsaTestKey.from_seed(seed32)` with `.public_key_der` (the
  2614-byte SPKI), `.public_key_b64`, `.kid`, `.signing_key(status=...)` and
  `.sign(message, context=...)` (one of the four Tamga context strings). The private half has no
  export; `sign_with_raw_context` exists for **negative tests only**. A seed fixes the *key*;
  signatures stay randomised, so never compare two of them.
- `build_license_file` and `build_machine_file` (plain or `encrypted=True`), `build_offline_proof`
  (`v3.`), and `build_signed_validation_response` (the `{"meta":{"signed":{...}}}` envelope, four-
  or five-component form chosen by whether `request_body` is given).
- `license_payload`, `machine_payload`, `offline_proof_payload` and `validation_response_body`:
  minimal valid payloads with every field overridable (pass `attributes={...}` to change any
  `data.attributes` member). Every builder also takes a raw JSON `str`/`bytes` payload, which is
  signed exactly as given.
- `build_signing_key_set(current, *retired)`: one active key plus retired ones, like an account
  that has rotated. A retired key still verifies files and proofs but never a validation reply.

## Security notes

- **Both offline-file AES keys are HKDF-SHA256 derived.** License file:
  `salt = "tamga:license-file-key-v1"`, `ikm = the license key`, `info = "license-file"`
  (`src/tamga/crypto/hkdf.py::derive_license_file_key`). Machine file: `salt =
  "tamga:machine-file-key-v1"`, `ikm = the license key`, `info = the machine's fingerprint`
  (`src/tamga/crypto/hkdf.py::derive_machine_file_key`), so a machine file only decrypts on the
  machine it was issued for. The former zero-pad/truncate license-file transform was **removed,
  not deprecated** — the module that implemented it no longer exists.
- **The file's signed `exp` and the licence's own `expiry` are two different checks.** The signed
  payload carries `iat`/`exp`/`jti`/`kid` inside the signed bytes, and
  `src/tamga/checkout/license_file.py::LicenseFile.verify` rejects a file past its `exp` with
  `LicenseFileExpired` using a deliberately small 60-second clock-skew tolerance
  (`CLOCK_SKEW_TOLERANCE_SECONDS`). That is the *file's* lifetime: the server caps it at the
  licence expiry but applies no default `ttl`, so a perpetual licence's file has no `exp` at all.
  The licence's own `expiry` and `suspended` flag are enforced separately by
  `enforce_license_state` (on by default), which also covers an older server that issues an `exp`
  beyond the licence's expiry. A file issued in the future (`iat` ahead of the clock) is refused
  as `FileNotYetValid`. The client's clock is under the attacker's control, so pass
  `verify(..., now=<server-supplied timestamp>)` if you are defending against a rewound clock.
  `LicenseFile.is_expired()` reads the *unsigned* `expiry` metadata and is advisory only.
- **Secrets never print.** `BearerAuth`, `BasicAuth`, `LicenseAuth`, `QueryParamAuth`,
  `TamgaConfig`, `TamgaClient` and `LicenseResource` redact the credential in `repr`/`str`
  (`***`), and a transport error raised by this SDK has its query string and the request's
  credentials stripped (query-param auth puts the credential in the URL; prefer a header
  transport). Redaction is display-only: `resource.attributes["key"]` still holds the key.
- **Validation replies can be signed and checked.** `TamgaConfig.response_signing` asks the three
  validation endpoints to sign their reply (`Tamga-Accept-Signature: algorithm="ml-dsa-87";
  nonce="…"`). A signed 2xx reply is a body envelope,
  `{"meta":{"signed":{"body","content_digest","signature_input","signature"}}}`, signed with
  ML-DSA-87 under the context `tamga/validation-response/v1` over an RFC 9421 subset with a
  SHA-512 `content_digest` of the inner body. The SDK parses the envelope strictly, verifies it
  against the key its `keyid` names (and no other, and only if that key is live: status exactly
  `"active"` and no `retired` value), and returns the decoded inner body; it never
  falls back to an unsigned body. With `require=True` a 2xx reply that is not an envelope is
  refused too. Only 2xx replies are checked.
- **Signatures cover `enc`'s base64 string, not its decoded bytes.** Both file types sign
  `enc.encode("ascii")` (`src/tamga/checkout/license_file.py::LicenseFile.verify`). It is the
  easiest thing to get backwards when reimplementing verification.
- **`alg` is never trusted to pick an algorithm.** It sits in the unsigned outer envelope, so it is
  matched exactly against the two ML-DSA-87 values before anything is verified, and there is only one
  verifier to fall through to. If you pass `MachineFile.verify(..., scheme=...)`, take it from the
  license's own `scheme` field; anything other than `ML_DSA_87_SIGN` (or null) is rejected up front
  with `SchemeNotSupportedError` (`src/tamga/checkout/machine_file.py`, module docstring).
- **Public keys and signatures are parsed strictly.** The key must be a 2614-byte ML-DSA-87
  SubjectPublicKeyInfo (the fixed 22-byte prefix plus the 2592-byte raw key; any other key type is
  refused), and a signature must be exactly 4627 bytes (`src/tamga/crypto/ml_dsa.py`).
- **Each format has its own signing context, chosen by the API you call.** Licence files verify
  under `tamga/license-file/v1`, machine files under `tamga/machine-file/v1`, offline proofs under
  `tamga/offline-proof/v3` and signed replies under `tamga/validation-response/v1`. The
  certificate's `BEGIN` label is outside the signature, so it is only checked against the class
  you used, never used to pick the context: a machine file handed to `LicenseFile` is refused.
- **HTTP 429 is live and handled.** `src/tamga/client.py::_request_with_retry` retries while the
  server answers `429`. `src/tamga/client.py::_retry_delay` prefers the server's `Retry-After`
  but caps it at 60s, otherwise using jittered exponential backoff so a fleet does not reconverge
  into the spike it was backing off from. `src/tamga/client.py::_is_retryable` scopes auto-retry
  to every `GET` plus exactly seven `POST` actions — `validate`, `validate-key`, `check-in`,
  `check-out`, `ping`, `ping-heartbeat`, `reset-heartbeat` — because those are the calls a client
  makes on a timer. (`ping-heartbeat` does **not** end with `/actions/ping`; that suffix matches
  only the process route, so it needs its own entry.) Creates are
  deliberately excluded: retrying `POST /machines` risks burning a second seat. Tune with
  `TamgaConfig(max_retries=...)`; `0` disables retries and the raised
  `tamga.errors.RateLimitedError` still carries `retry_after`.
- **The license read routes are not scoped to the calling license.** `licenses.get(license_id)`
  and `licenses.get_policy(license_id)` reach `GET /licenses/{id}` and
  `GET /licenses/{id}/policy`, which authorize on the `license.read` permission and the account
  resolved from the bearer — and on nothing else. Any license key that authenticates can therefore
  read *every* license in the same account, including each one's `attributes.key` in plain text.
  Both methods are exposed because reading your own policy is how the heartbeat window is
  discovered at all, but do not mistake the surface for a scoped one: never embed a license key in
  a context where an attacker recovering it should not also be able to enumerate the account's
  other keys. This is server-side behaviour the SDK cannot fix; it has been reported upstream.
- **The machine routes are unscoped too, and three of them write.** The server has a
  `require_license_scope` check that confines a license credential to its own license, and it is
  applied to exactly five routes: `validate`, `validate-key`, `quick-validate`, and both license
  check-out variants. It is applied to **no** machine route. A license token's default permissions
  include `machine.read`, `machine.update` and `machine.delete`, so `machines.list`,
  `machines.get`, `machines.update` and `machines.delete` all reach every machine in the account —
  not just the ones on the calling license. Read is the same exposure as the license routes above;
  update and delete are worse, because they change state. Treat a license key as an
  account-scoped credential in your threat model, not a license-scoped one. Reported upstream.
- **Verification failures stay uniform inside a step.** A wrong key, a malformed key, and a
  tampered message all collapse to one `InvalidSignature`
  (`src/tamga/crypto/ml_dsa.py::verify`). The steps themselves remain distinguishable on
  purpose: `InvalidSignature` (not authentic), `InvalidTag` (authentic but decryption failed),
  `LicenseFileExpired` (authentic but expired), `ValueError` (malformed input that never reached
  a cryptographic operation).
- **`activate_machine` never fails open.** After creating the machine it validates (with your
  `scope` and `TamgaConfig.product_id`) and keeps the seat only on `VALID`; any other verdict
  deletes the machine and raises, and a failed delete is reported with both failures
  (`ActivationRejected.rollback_error`) instead of swallowed.
- **Deactivating with a licence key can be refused with `422 TRANSFER_LIMIT_EXCEEDED`.**
  `machines.delete(machine_id)` made with a licence key counts as a seat transfer, and a policy with
  `max_transfers_per_year` refuses it once the yearly limit is used up. The SDK has no dedicated
  class for the code, so it arrives as a `TamgaError` with `status == 422` and
  `code == "TRANSFER_LIMIT_EXCEEDED"`: branch on `code`, and never swallow it, because the seat is
  still taken. A licence-key delete of a machine whose clone status is `CONFIRMED` is refused
  with `409 CLONE_STATUS_LOCKED` the same way. A machine created less than 15 minutes ago that was never used (no validation, check-out or
  heartbeat) is not charged, so the SDK's own `activate_machine` rollback needs no handling here.
- **`except TamgaError:` catches everything raised against the server.** That includes
  `MachineOverLimitError` from `activate_machine`, which reports a licence at its machine / core /
  memory / disk limit. It also subclasses `ValueError`, deliberately and permanently, because both
  activation rejection paths used to raise a bare `ValueError` — so existing `except ValueError:`
  handlers keep working. Do not confuse it with the plain `ValueError`s above: those come from the
  *offline* parsers and mean "this input is malformed", where failing closed is correct. An
  over-limit rejection means the server said no, and carries `validation_code` plus a
  `rolled_back` flag saying whether a machine row was created and then deleted.

Report suspected vulnerabilities privately to **security@tamga.sh** — see
[`SECURITY.md`](SECURITY.md).

## Known gaps

- **Sync only.** `TamgaClient` wraps `httpx.Client`; there is no async client yet.
- **No session-cookie transport.** Browser/portal only, out of scope here.
- **`204` from the upgrade check has two meanings, and no client can tell them apart.**
  `releases.check_for_upgrade` returns `None` both when nothing newer exists *and* when something
  newer exists that this license is not entitled to. That is deliberate server-side — a denial
  would leak "a newer version exists but you can't have it" — so report `None` as *no update is
  available to you*, never as "you are up to date". A suspended license is a separate `403`.
- **The `releases` resource is camelCase; almost nothing else is.** `check_for_upgrade` returns a
  release whose owning product arrives as `productId`, not `product_id` — `ReleaseAttributes` is
  one of only ten attribute structs on the server that carry `rename_all = "camelCase"`. Its
  `created`/`updated` are the exception inside the exception: explicit serde renames override the
  camelCase rule, so those two are spelled as they are everywhere else. Machines, policies,
  licenses, components and processes are all snake_case.
- **There is no exact fingerprint filter on `GET /machines`.** The server offers
  `filter[license|owner|group|platform]` and a free-text `filter[q]`, and `filter[q]` is a
  case-insensitive substring match across `name`, `hostname` *and* `fingerprint`, truncated to 200
  characters. `machines.find_by_fingerprint` therefore narrows with the search and then compares
  exactly client-side; both approximations run toward a superset, so it never returns a machine
  with a different fingerprint, but it costs a scan rather than a lookup.
- **Do not rely on a listed machine carrying its license.** `MachineResource.license_id` (and
  `policy_id`, `owner_id`, `group_id`, `environment_id`) are filled when the server sends them —
  a machine out of a verified `.mach` file always has the first two — but an older server omits
  them, so `filter[license]` on `machines.list` stays the thing that ties a machine to a license
  and there may be nothing on the resource to check the answer against. `find_by_fingerprint` therefore *requires* a `license_id` rather than defaulting to an
  account-wide scan: an unscoped result is a row the caller cannot attribute and must not act on.
  A deliberate account-wide search is still available through `machines.list(search=...)`, where
  it is explicit.
- **A cross-license `409 FINGERPRINT_TAKEN` is not recoverable, deliberately.** All three
  `machine_uniqueness_strategy` values include the caller's own license in the duplicate check —
  `UNIQUE_PER_LICENSE` matches its rows exactly, `UNIQUE_PER_POLICY` joins on the policy that
  license already belongs to, `UNIQUE_PER_ACCOUNT` covers everything — so a genuine re-activation
  of the same license and fingerprint is always found and returned. What the two wider scopes add
  is the *cross-license* conflict, and `activate_machine_idempotent` re-raises rather than
  returning that machine: it belongs to another license, the caller would heartbeat and check it
  out while this license's `machines_count` stayed at zero, and that is precisely the seat-sharing
  the wider scopes exist to prevent.
- **`GET /policies/{id}` always fails under license-key auth.** It authorizes on the `policy.read`
  permission, which is not in the license-token permission set. Read the policy through
  `licenses.get_policy(license_id)` instead — same resource, but a route gated on `license.read`,
  which a license credential does hold. `policies.get` exists for callers holding a privileged
  token.
- **The license read routes are not scoped to the calling license.** `GET /licenses/{id}` and
  `GET /licenses/{id}/policy` authorize on `license.read` and the account resolved from the
  bearer, and nothing further — so any license key that authenticates can read every license in
  the same account, `attributes.key` included, in plain text. Server-side behaviour this SDK
  cannot fix and does not work around; reported upstream.
- **`check_in_interval` wire values are adverbial, and the server ignores the field anyway.**
  The four storable values are `daily`/`weekly`/`monthly`/`yearly` — `policies/enums.rs:27` and
  the column's own `CHECK` constraint both pin exactly those. Releases up to 1.0.4 modelled them
  as `day`/`week`/`month`/`year` and constructed the enum strictly, so **any** policy with a
  cadence configured raised `ValueError` out of `licenses.get_policy` / `policies.get` and took
  the entire policy read down with it. Fixed in 1.1.0: `CheckInInterval` carries the adverbial
  values, keeps the noun spellings as aliases (`CheckInInterval.DAY is CheckInInterval.DAILY`),
  and accepts either spelling on the wire. A cadence outside the four still raises, deliberately —
  `check_in_interval=None` means "no cadence configured", so guessing it would tell you there is
  no schedule on a license that has one. Separately, the server does not act on this field at all:
  `validate_license.rs:394-403` matches the *noun* spellings, so no storable value matches and
  every cadence is enforced as thirty days (`tamga-api-internal#3`). Read `require_check_in`
  before scheduling check-ins, and do not assume the interval you set is the one being enforced.
- **`PolicyResource` does not model `max_memory` / `max_disk`.** The server enforces both during
  validation but no policy serializer emits either — the one response shape for the resource
  carries `max_machines` and `max_cores` and stops there. They are writable through the
  create/update request bodies and readable nowhere, so the only way to observe either limit is a
  `TOO_MUCH_MEMORY` / `TOO_MUCH_DISK` validation code. Both fields were dropped from the dataclass
  in 1.1.0; reading `policy.max_memory` still returns the `None` it always returned, now with a
  `DeprecationWarning`, until 2.0.0 removes it. A type checker flags it today. Passing either name
  to `PolicyResource(...)` raises `TypeError` as of 1.1.0.
- **`machines.update` cannot clear a field.** Every column is applied through
  `COALESCE(new, existing)` server-side, so an omitted or `None` field means "leave alone", never
  "set to null". Its response also judges `heartbeat_status`/`next_heartbeat_at` against the 600s
  fallback rather than the policy window — that query does not join `policies`. Read the machine
  back with `machines.get` when either field matters.
- **Whether `heartbeat_status` can say `DEAD` depends on whether the server wrote or read.** The
  write-shaped routes preclude it by construction: a heartbeat ping reports the timestamp it just
  wrote (always `ALIVE` or `RESURRECTED`), a reset nulls it (`NOT_STARTED`), and a create never
  sets it (`NOT_STARTED`). The read paths do not, so `machines.get`, `machines.list` and machine
  checkout all carry a genuine staleness verdict. `PATCH` sits between the two: it writes, but
  never to `last_heartbeat_at`, so it *can* report `DEAD` — just judged against the 600s fallback,
  since that query does not join the policy. A `DEAD` reading still never means the row was
  deleted, so it is information rather than a stop condition: `HeartbeatScheduler` stops for no
  status at all — only `stop()`, cancellation, or a `404` from the ping (the row is gone —
  re-activate) ends the loop.
- **Request bodies are enveloped on some endpoints and flat on others.** Responses are JSON:API
  documents throughout, but requests are not: `machines.create` and `machines.update` send
  `{"data": {"type", "attributes", ...}}`, while `components.create` and `processes.create` send
  their fields at the top level, because those two handlers deserialize into plain structs. It is
  a per-endpoint fact with no rule behind it, and normalizing the two to match breaks one of them.
- **Nothing reaps process rows server-side.** The 30s process window exists but no scheduled job
  acts on it, so a process that merely stops pinging holds its slot against `policy.max_processes`
  forever. Deleting it is the application's job: call `processes.delete`, or use
  `ProcessHeartbeatScheduler.dispose` (or the scheduler as a context manager), which stops the
  loop and deletes the row together.
- **`reset_heartbeat` and `generate_offline_proof` always fail under license-key auth.** Both are
  role-gated (admin / developer / product token / environment token), so a license key gets `403`
  every time. `ping_heartbeat` is permission-only and works.
- **`X-RateLimit-*` response headers are not surfaced.** `Retry-After` on a `429` is the only
  rate-limit signal this SDK reads (`src/tamga/transport.py::parse_retry_after`), and only its
  delta-seconds form is honored — the HTTP-date form is ignored rather than risking a date being
  misread as a duration.
- **5 of the 24 `ValidationCode` members are declared but never emitted** (`BANNED`,
  `COMPONENTS_SCOPE_MISMATCH`, `NOT_FOUND` — which comes back as a raw HTTP 404 — and the
  `CHECKSUM`/`VERSION` scope mismatches, whose scope keys are rejected outright rather than
  evaluated). `HEARTBEAT_NOT_STARTED` / `HEARTBEAT_DEAD` (fingerprint scope under
  `require_heartbeat`) and `TOO_MANY_USERS` are reachable since the API patch; none is an
  over-limit code. `CLONE_DETECTED` needs a fingerprint-scoped validation and
  `clone_response = RESTRICT`. Per-member reachability is documented in `src/tamga/models/validation.py`.
- **Six `LicenseScope` fields are enforced** — `product`, `policy`, `user`, `environment`,
  `entitlements`, and `fingerprint` — by `validate_by_id` and, as a top-level `scope` member, by
  `validate_by_key`. An older server drops `scope` on `validate-key` silently; the SDK therefore
  also checks `product`/`policy` against the reply's ids and flips an absent or different one to
  `PRODUCT_SCOPE_MISMATCH`/`POLICY_SCOPE_MISMATCH`. `quick_validate` takes no scope and its flat
  reply carries no licence data, so a product pin cannot be asserted on it — a pinned or scoped
  client must use `validate_by_id`. `version` and `checksum` are **not** ignored: sending either
  makes the server reject the entire validate call with `422 SCOPE_NOT_SUPPORTED`, so this SDK
  deprecates them and does not put them on the wire.
- **License entitlements cannot be paginated.** The server ignores `page[after]` on
  `/licenses/{id}/entitlements` (the listing unions direct and policy-inherited rows), so
  `entitlements.list` always returns `next_after=None` and `list_all` is a single request capped
  at 100 rows. A license with more than 100 effective entitlements cannot be enumerated in full,
  which makes a negative `has_entitlement` authoritative only below that ceiling.
  `components.list` is genuinely keyset-paginated and does page to completion.
- **`quick_validate` records nothing if the request carries an `Origin` header.** The server skips
  the `last_validated_at` write and returns a byte-identical response, so a proxy that injects
  `Origin` silently disables it. This SDK never sends `Origin`; use `validate_by_id` when the
  write matters.
- **No CLI.** The package ships a library only.

## Documentation

- [tamga.sh](https://tamga.sh) — product documentation and the account console.
- [`SECURITY.md`](SECURITY.md) — the crypto assumptions an integrator is trusting, and how to
  report a vulnerability.
- [`CLAUDE.md`](CLAUDE.md) — dense, gotcha-first architecture/crypto reference for anyone
  modifying this codebase.
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — dev setup, test/lint/type-check commands, PR
  expectations.
- Every public symbol carries a Google-style docstring; `help(tamga.TamgaClient)` and your IDE
  are the API reference until a generated docs site lands.

## License

MIT — see [LICENSE](LICENSE).
