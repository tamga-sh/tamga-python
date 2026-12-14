# Offline-activation conformance vectors (module 21)

These two files are copied **byte for byte** from the Tamga API repository. Both were made by
an implementation independent of the server and of every SDK (Python `cryptography` >= 48,
`tests/fixtures/generate_ml_dsa_vectors.py` in the API repository). Nothing here was produced by
this SDK.

| File here | Source in the API repo | SHA-256 |
|---|---|---|
| `offline-request-v1.json` | `tests/fixtures/offline-request-v1.json` | `1cb9793433e4b3b94ab0297e28e149255a47914adb8817965d8926829d42ec14` |
| `offline-bundle-v1.json` | `tests/fixtures/offline-bundle-v1.json` | `20af33785c956817ba631df41f0096caaff156d09175b275692ed83139eb080f` |

- **Source repository:** `tamga-api-internal`
- **Branch:** `feat/offline-activation-contract`
- **Commit:** `c2fa94720af40891e6ac97e314a0f5057f932f56`
- **Status:** provisional. The PR-A1 merge commit on the API's `main` replaces this entry once the
  orchestrator announces it; the byte-equality test (`tests/test_offline_vectors_provenance.py`)
  then pins the hashes above to that commit's files.

The wire contract these vectors pin is `docs/sdk.md` section 19 and
`docs/plans/21-offline-activation.md` section 3 in the API repository.

ML-DSA signing is randomised (hedged), so the bundle vectors are **verify-only**: tests verify
every signature and every refusal, and never compare a regenerated signature with a committed one.
**The private key in `offline-bundle-v1.json` is public** (it is in the file so a test can build
extra signed inputs). It must never appear in a production key set.

Do not hand-edit these files and do not replace one with output this SDK produced. To refresh,
re-copy from the API repository with `cp`, update the hashes above and re-run the suite.
