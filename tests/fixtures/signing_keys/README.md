# Signing-key fixtures

## `list_response.json` — a `GET /signing-keys` response body

The body has the wire shape documented in the API's `docs/sdk.md` (section on the key set,
API 0.6.0): `type: signing-keys`, `id` = the `kid`, `attributes.algorithm = "ml_dsa_87"`, and
`attributes.publicKey/status/created/retired`. Every `publicKey` is a standard-base64 2614-byte
ML-DSA-87 SubjectPublicKeyInfo, and every `id` is the real `kid` of the key beside it (first 8 bytes
of SHA-384 over the SPKI DER, lower-case hex), so a parser that read the wrong attribute could
not still look self-consistent.

The first two keys are the public keys of the vendored conformance vectors
(`../ml_dsa/ml_dsa_vectors.json`: `key.public_key_spki_b64` and `other_public_key_spki_b64`); the
third is a throwaway public key whose private half was discarded.

`publicKey` is the one camelCase attribute in an otherwise snake_case attribute bag. Do not
"normalize" the casing here, and do not make the parser accept both spellings: that would make
this fixture unable to fail (this repo once shipped exactly that bug for a release's `productId`).

The body deliberately contains:

| resource | why |
|---|---|
| an `active` key with **no `retired` member at all** | the current key, and the case where the server omits the field rather than sending `null` |
| a `retired` key carrying a `retired` timestamp | the rotation case this whole feature exists for; retired keys **are** served |
| a second, older `retired` key | more than one rotation has happened, so selection cannot pass by picking "the other one" |

The `kid` known answers themselves live in `tests/test_signing_key_ids.py`.
