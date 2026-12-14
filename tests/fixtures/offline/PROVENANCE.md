# Offline-activation conformance vectors (module 21)

The two `offline-*-v1.json` files are copied **byte for byte** from the Tamga API repository. Both were made by
an implementation independent of the server and of every SDK (Python `cryptography` >= 48,
`tests/fixtures/generate_ml_dsa_vectors.py` in the API repository). Nothing here was produced by
this SDK.

| File here | Source in the API repo | SHA-256 |
|---|---|---|
| `offline-request-v1.json` | `tests/fixtures/offline-request-v1.json` | `1cb9793433e4b3b94ab0297e28e149255a47914adb8817965d8926829d42ec14` |
| `offline-bundle-v1.json` | `tests/fixtures/offline-bundle-v1.json` | `081d93ee528b37dbcfef91edf20422d23e9e36b64b640211acc18a6fa2643f6e` |
| `server-minted/activate_valid.req` | generated, see below | `c98d9ecc929458ff32175caf5d992d681c56415efd52591eb59f4d63a7a68d94` |
| `server-minted/activate_valid.tamga` | generated, see below | `ac6cb432c92e5212fe9d8636a5e91f5c801a02551443eabb85570c9f4b8cf04e` |
| `server-minted/manifest.json` | generated, see below | `bc4eac21b99515e70421fe0a551568de79f88fbe14f651037f3389907b172ca5` |
| `server-minted/renew_older_than_activation.req` | generated, see below | `0fc08e71169944136ddf7e26631aba2b8d76bccbec46f1b651f40e1ea6f6add0` |
| `server-minted/renew_older_than_activation.tamga` | generated, see below | `ca7acc4e867ece8a3f9033d53acb372dadc18d3f84ac4919cd1f5fa33a85a174` |
| `server-minted/renew_valid.req` | generated, see below | `42141e4ac07ab594d2cdf4ec8c1feefd2c7c0cf41768908d69afcbef1601cbf4` |
| `server-minted/renew_valid.tamga` | generated, see below | `a1b9a5bd33080021a889acac6cadf447674b64b14278aba36ebb7039eedd32cd` |

- **Source repository:** `tamga-api-internal`
- **Branch:** `main` (the PR-A1 merge)
- **Commit:** `75d878416fa127e7bcaafadb7d57d39adb5365db`
- **Status:** final. Both `offline-*-v1.json` files were re-copied from that commit with
  `git archive` and are byte-identical (`cmp`) to the ones that were first vendored from the
  contract branch (`c7fb0aeab97ae33968c0bc517ad54e3746cea048`); the hashes above are unchanged.
  `tests/test_offline_vectors_provenance.py` pins them.

The wire contract these vectors pin is `docs/sdk.md` section 19 and
`docs/plans/21-offline-activation.md` section 3 in the API repository.

`server-minted/` is the output of `cargo run --example gen_offline_bundle_fixtures -- <dir>` in the
API repository (`examples/gen_offline_bundle_fixtures.rs`): bundles made by the server's own
encoders, with real encrypted `.lic` and machine files, a known licence key and fingerprint, and a
manifest naming the request each answers and the outcome an SDK must see. That output is not
committed in the API repository; these files are the run the Rust SDK vendored (its branch
`feat/offline-activation`, same hashes), copied unchanged so every SDK tests the same bytes.
Regenerating changes every signature and `jti`, so they are verify-only.

ML-DSA signing is randomised (hedged), so the bundle vectors are **verify-only**: tests verify
every signature and every refusal, and never compare a regenerated signature with a committed one.
**The private key in `offline-bundle-v1.json` is public** (it is in the file so a test can build
extra signed inputs). It must never appear in a production key set.

Do not hand-edit these files and do not replace one with output this SDK produced. To refresh,
re-copy from the API repository with `cp`, update the hashes above and re-run the suite.
