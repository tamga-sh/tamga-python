"""Opening a bundle: the server vectors, the opaque error and the key rules."""

from __future__ import annotations

import base64
import json
from typing import Any

import pytest

from tamga.checkout.key_set import SigningKeySet
from tamga.crypto.ml_dsa import (
    LICENSE_FILE_CONTEXT,
    OFFLINE_BUNDLE_CONTEXT,
    UnsupportedBackendError,
)
from tamga.models.signing_key import RETIRED_STATUS, SigningKey
from tamga.offline import bundle as bundle_module
from tamga.offline.bundle import PEM_FOOTER, PEM_HEADER, open_bundle
from tamga.offline.errors import OfflineBundleInvalid
from tamga.offline.request import RequestKind
from tamga.testing import MlDsaTestKey, offline_bundle_armour, offline_bundle_from_json
from tests.offline_support import load_vectors

VECTORS = load_vectors("offline-bundle-v1.json")
CASES = VECTORS["cases"]
OK = [c for c in CASES if c["expect"] == "ok"]
REFUSED = [c for c in CASES if c["expect"] != "ok"]
FIXED_MESSAGE = "offline bundle is invalid (OFFLINE_BUNDLE_INVALID)"


def key_set(case: dict[str, Any]) -> SigningKeySet:
    return SigningKeySet.from_public_keys(case["trusted_keys"])


def test_the_vector_file_carries_both_outcomes() -> None:
    assert len(OK) == 5
    assert len(REFUSED) == 22
    assert VECTORS["context"] == "tamga/offline-bundle/v1"
    assert VECTORS["context"].encode() == OFFLINE_BUNDLE_CONTEXT
    assert {c["expect"] for c in REFUSED} == {"OFFLINE_BUNDLE_INVALID"}


@pytest.mark.parametrize("case", OK, ids=[c["name"] for c in OK])
def test_every_valid_vector_opens_to_the_decoded_payload(case: dict[str, Any]) -> None:
    opened = open_bundle(case["bundle"], key_set(case), live_keys_only=True)

    payload = case["payload"]
    attributes = payload["data"]["attributes"]
    assert opened.info.kind is RequestKind(attributes["kind"])
    assert opened.info.jti == payload["meta"]["jti"] == payload["data"]["id"]
    assert opened.info.iat == payload["meta"]["iat"]
    assert opened.info.exp == payload["meta"].get("exp")
    assert opened.info.kid == payload["meta"]["kid"]
    assert opened.info.license_id == attributes["license_id"]
    assert opened.info.machine_id == attributes["machine_id"]
    assert opened.info.request_nonce == attributes["request_nonce"]
    assert opened.info.request_digest == attributes["request_digest"]
    assert opened.account_id == attributes["account_id"]
    assert opened.product_id == attributes["product_id"]
    assert opened.fingerprint == attributes["fingerprint"]
    assert opened.license_file == attributes["license_file"]
    assert opened.machine_file == attributes["machine_file"]


@pytest.mark.parametrize("case", REFUSED, ids=[c["name"] for c in REFUSED])
def test_every_refused_vector_is_the_one_opaque_error(case: dict[str, Any]) -> None:
    for live in (True, False):
        with pytest.raises(OfflineBundleInvalid) as caught:
            open_bundle(case["bundle"], key_set(case), live_keys_only=live)
        assert str(caught.value) == FIXED_MESSAGE
        assert caught.value.code == "OFFLINE_BUNDLE_INVALID"


def test_the_vectors_that_fail_at_or_before_the_signature_are_all_covered_by_the_bare_error() -> (
    None
):
    names = {c["name"] for c in REFUSED}

    assert {"signed_with_empty_context", "signed_by_a_key_not_in_the_set"} <= names


def test_nothing_is_decoded_before_the_signature_verified(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(_enc: str) -> dict[str, Any]:
        raise AssertionError("the payload was decoded before the signature check")

    monkeypatch.setattr(bundle_module, "_decode_payload", forbidden)

    for name in (
        "tampered_enc_one_character",
        "tampered_signature",
        "signed_by_a_key_not_in_the_set",
        "wrong_context_licence_file",
        "empty_trusted_set",
        "wrong_alg_empty",
    ):
        case = next(c for c in CASES if c["name"] == name)
        with pytest.raises(OfflineBundleInvalid):
            open_bundle(case["bundle"], key_set(case), live_keys_only=True)


def test_the_valid_activate_vector_names_the_vector_key() -> None:
    case = OK[0]
    assert case["trusted_keys"] == [VECTORS["key"]["public_key_spki_b64"]]
    assert case["payload"]["meta"]["kid"] == VECTORS["key"]["kid"]


def test_a_retired_key_may_not_vouch_for_a_fresh_import_but_may_for_an_installed_bundle() -> None:
    case = OK[0]
    retired = SigningKeySet([SigningKey.ml_dsa_87(case["trusted_keys"][0], status=RETIRED_STATUS)])

    with pytest.raises(OfflineBundleInvalid):
        open_bundle(case["bundle"], retired, live_keys_only=True)
    assert open_bundle(case["bundle"], retired, live_keys_only=False).info.jti


def test_only_the_active_key_of_a_rotated_set_vouches_for_an_import() -> None:
    old, new = MlDsaTestKey.generate(), MlDsaTestKey.generate()
    keys = SigningKeySet([new.signing_key(status="active"), old.signing_key(status=RETIRED_STATUS)])
    payload = json.dumps(_minimal_payload())
    by_new = offline_bundle_from_json(new, payload)
    by_old = offline_bundle_from_json(old, payload)

    assert open_bundle(by_new, keys, live_keys_only=True).info.kind is RequestKind.ACTIVATE
    with pytest.raises(OfflineBundleInvalid):
        open_bundle(by_old, keys, live_keys_only=True)
    assert open_bundle(by_old, keys, live_keys_only=False).info.kind is RequestKind.ACTIVATE


def _minimal_payload(**attribute_changes: Any) -> dict[str, Any]:
    jti = "01936f3e-0000-7000-8000-00000000f001"
    nonce = base64.urlsafe_b64encode(bytes(32)).rstrip(b"=").decode()
    attributes: dict[str, Any] = {
        "kind": "activate",
        "account_id": "01936f3e-0000-7000-8000-00000000a001",
        "product_id": "01936f3e-0000-7000-8000-00000000d001",
        "license_id": "01936f3e-0000-7000-8000-00000000b001",
        "machine_id": "01936f3e-0000-7000-8000-00000000e001",
        "fingerprint": "fp",
        "request_nonce": nonce,
        "request_digest": "0" * 64,
        "license_file": "-----BEGIN LICENSE FILE-----",
        "machine_file": "-----BEGIN MACHINE FILE-----",
    }
    attributes.update(attribute_changes)
    return {
        "data": {"type": "offline-bundles", "id": jti, "attributes": attributes},
        "meta": {"iat": 100, "exp": 200, "jti": jti, "kid": "0123456789abcdef"},
    }


def _open(key: MlDsaTestKey, payload: Any) -> Any:
    keys = SigningKeySet([key.signing_key()])
    return open_bundle(
        offline_bundle_from_json(key, json.dumps(payload)), keys, live_keys_only=True
    )


@pytest.mark.parametrize(
    "mutate",
    [
        lambda p: p["data"].update(type="licenses"),
        lambda p: p["data"].update(id="01936f3e-0000-7000-8000-00000000f002"),
        lambda p: p["data"].pop("id"),
        lambda p: p["data"]["attributes"].update(kind="deactivate"),
        lambda p: p["data"]["attributes"].update(kind="other"),
        lambda p: p["data"]["attributes"].update(kind=None),
        lambda p: p["data"]["attributes"].pop("license_file"),
        lambda p: p["data"]["attributes"].update(machine_file=""),
        lambda p: p["data"]["attributes"].update(fingerprint=5),
        lambda p: p["data"]["attributes"].update(request_nonce="A" * 42),
        lambda p: p["data"]["attributes"].update(request_nonce="A" * 42 + "B"),
        lambda p: p["data"]["attributes"].update(request_digest="A" * 64),
        lambda p: p["data"]["attributes"].update(request_digest="0" * 63),
        lambda p: p["data"].update(attributes=[]),
        lambda p: p.pop("meta"),
        lambda p: p["meta"].update(iat=-1),
        lambda p: p["meta"].update(iat=True),
        lambda p: p["meta"].update(iat="100"),
        lambda p: p["meta"].update(exp=100),
        lambda p: p["meta"].update(exp="200"),
        lambda p: p["meta"].update(exp=1.5),
        lambda p: p["meta"].pop("kid"),
        lambda p: p["meta"].update(jti=""),
    ],
)
def test_a_validly_signed_payload_of_the_wrong_shape_is_refused(mutate: Any) -> None:
    key = MlDsaTestKey.generate()
    payload = _minimal_payload()
    mutate(payload)

    with pytest.raises(OfflineBundleInvalid):
        _open(key, payload)


def test_unknown_members_are_ignored_everywhere() -> None:
    key = MlDsaTestKey.generate()
    payload = _minimal_payload(future="x")
    payload["extra"] = 1
    payload["data"]["extra"] = 2
    payload["meta"]["extra"] = 3
    del payload["meta"]["exp"]

    opened = _open(key, payload)

    assert opened.info.exp is None


def test_the_envelope_may_carry_unknown_members() -> None:
    key = MlDsaTestKey.generate()
    payload = base64.b64encode(json.dumps(_minimal_payload()).encode()).decode()
    envelope = {
        "enc": payload,
        "sig": base64.b64encode(
            key.sign(payload.encode(), context=OFFLINE_BUNDLE_CONTEXT)
        ).decode(),
        "alg": "base64+ml-dsa-87",
        "future": [1],
    }
    text = _armour_text(envelope)

    assert open_bundle(text, SigningKeySet([key.signing_key()]), live_keys_only=True).info.jti


def _armour_text(envelope: Any) -> str:
    body = base64.b64encode(json.dumps(envelope).encode()).decode()
    return f"{PEM_HEADER}\n{body}\n{PEM_FOOTER}"


@pytest.mark.parametrize(
    "wrap",
    [
        lambda body: f"{PEM_HEADER}{body}{PEM_FOOTER}",
        lambda body: f"  \r\n{PEM_HEADER}\r\n{body}\r\n{PEM_FOOTER}\n\n",
        lambda body: (
            PEM_HEADER
            + "\n"
            + "\n".join(body[i : i + 64] for i in range(0, len(body), 64))
            + "\n"
            + PEM_FOOTER
        ),
        lambda body: (
            PEM_HEADER
            + "\n"
            + " ".join(body[i : i + 7] for i in range(0, len(body), 7))
            + "\n"
            + PEM_FOOTER
        ),
    ],
)
def test_any_wrapping_and_surrounding_whitespace_is_accepted(wrap: Any) -> None:
    key = MlDsaTestKey.generate()
    text = offline_bundle_from_json(key, json.dumps(_minimal_payload()))
    body = "".join(
        text.split()[1:-1]
        if False
        else text.replace(PEM_HEADER, "").replace(PEM_FOOTER, "").split()
    )

    assert open_bundle(wrap(body), SigningKeySet([key.signing_key()]), live_keys_only=True).info.jti


@pytest.mark.parametrize(
    "text",
    [
        "",
        PEM_HEADER,
        PEM_HEADER + PEM_FOOTER,
        PEM_HEADER[:-3] + "\n" + PEM_FOOTER,
        PEM_HEADER + "\n!!!!\n" + PEM_FOOTER,
        PEM_HEADER + "\n" + base64.b64encode(b"[]").decode() + "\n" + PEM_FOOTER,
        PEM_HEADER + "\n" + base64.b64encode(b"{}").decode() + "\n" + PEM_FOOTER,
        PEM_HEADER
        + "\n"
        + base64.b64encode(b'{"enc":1,"sig":"","alg":"x"}').decode()
        + "\n"
        + PEM_FOOTER,
        PEM_HEADER
        + "\n"
        + base64.b64encode(b'{"enc":"a","enc":"b","sig":"","alg":"base64+ml-dsa-87"}').decode()
        + "\n"
        + PEM_FOOTER,
        PEM_HEADER
        + "\n"
        + base64.b64encode(b'{"enc":"a","sig":"!","alg":"base64+ml-dsa-87"}').decode()
        + "\n"
        + PEM_FOOTER,
        None,
        5,
        b"bytes",
    ],
)
def test_malformed_text_is_the_opaque_error(text: Any) -> None:
    key = MlDsaTestKey.generate()

    with pytest.raises(OfflineBundleInvalid) as caught:
        open_bundle(text, SigningKeySet([key.signing_key()]), live_keys_only=True)
    assert str(caught.value) == FIXED_MESSAGE


def test_a_non_ascii_or_surrogate_enc_is_refused_without_a_stray_exception() -> None:
    key = MlDsaTestKey.generate()
    for enc in ("é", "\ud800"):
        envelope = {
            "enc": enc,
            "sig": base64.b64encode(bytes(4627)).decode(),
            "alg": "base64+ml-dsa-87",
        }
        with pytest.raises(OfflineBundleInvalid):
            open_bundle(
                _armour_text(envelope), SigningKeySet([key.signing_key()]), live_keys_only=True
            )


def test_a_signature_by_another_context_is_not_a_bundle() -> None:
    key = MlDsaTestKey.generate()
    payload = base64.b64encode(json.dumps(_minimal_payload()).encode()).decode()
    text = offline_bundle_armour(key, LICENSE_FILE_CONTEXT, payload, "base64+ml-dsa-87")

    with pytest.raises(OfflineBundleInvalid):
        open_bundle(text, SigningKeySet([key.signing_key()]), live_keys_only=True)


def test_an_unusable_crypto_backend_is_not_folded_into_a_verdict(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def broken(*_args: Any, **_kwargs: Any) -> bool:
        raise UnsupportedBackendError("no ML-DSA")

    monkeypatch.setattr(bundle_module, "verify", broken)
    case = OK[0]

    with pytest.raises(UnsupportedBackendError):
        open_bundle(case["bundle"], key_set(case), live_keys_only=True)


# --- A29: the canonical text carries only what was signed ------------------------------------


def _padded(key: MlDsaTestKey, padding: int) -> str:
    payload = base64.b64encode(json.dumps(_minimal_payload()).encode()).decode()
    envelope = {
        "enc": payload,
        "sig": base64.b64encode(
            key.sign(payload.encode(), context=OFFLINE_BUNDLE_CONTEXT)
        ).decode(),
        "alg": "base64+ml-dsa-87",
        "pad": "x" * padding,
    }
    body = base64.b64encode(json.dumps(envelope).encode()).decode()
    return f"\n\n  {PEM_HEADER}\n{body}\n{PEM_FOOTER}\n" + " " * padding


def test_the_canonical_text_drops_unsigned_padding_and_unknown_members() -> None:
    key = MlDsaTestKey.generate()
    keys = SigningKeySet([key.signing_key()])
    original = _padded(key, 200_000)

    opened = open_bundle(original, keys, live_keys_only=True)

    assert len(opened.canonical) < 20_000
    assert '"pad"' not in base64.b64decode("".join(opened.canonical.split("\n")[1:-1])).decode()
    assert opened.canonical.startswith(PEM_HEADER + "\n")
    assert opened.canonical.endswith("\n" + PEM_FOOTER)


def test_the_canonical_text_opens_to_the_same_bundle_and_is_a_fixed_point() -> None:
    key = MlDsaTestKey.generate()
    keys = SigningKeySet([key.signing_key()])
    first = open_bundle(_padded(key, 10), keys, live_keys_only=True)

    again = open_bundle(first.canonical, keys, live_keys_only=True)

    assert again.info == first.info
    assert again.license_file == first.license_file
    assert again.canonical == first.canonical


def test_the_canonical_lines_are_sixty_four_columns() -> None:
    key = MlDsaTestKey.generate()
    opened = open_bundle(_padded(key, 10), SigningKeySet([key.signing_key()]), live_keys_only=True)

    body = opened.canonical.split("\n")[1:-1]

    assert all(len(line) == 64 for line in body[:-1])
    assert 0 < len(body[-1]) <= 64


# --- A33: sig and enc must be canonical base64 -----------------------------------------------


def _envelope_of(text: str) -> dict[str, Any]:
    body = "".join(line for line in text.split("\n") if not line.startswith("-----"))
    return json.loads(base64.b64decode(body))


def _armour_envelope(envelope: dict[str, Any]) -> str:
    return _armour_text(envelope)


def _noncanonical(value: str) -> str:
    """The same bytes with a different spelling: flip an unused bit of the last character."""
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    stripped = value.rstrip("=")
    padding = len(value) - len(stripped)
    assert padding, "the test needs a value with padding"
    last = alphabet.index(stripped[-1])
    flipped = last ^ 1  # the lowest bit is one of the unused ones when padding exists
    return stripped[:-1] + alphabet[flipped] + "=" * padding


def test_a_signature_with_non_zero_padding_bits_is_refused() -> None:
    key = MlDsaTestKey.generate()
    text = offline_bundle_from_json(key, json.dumps(_minimal_payload()))
    envelope = _envelope_of(text)
    keys = SigningKeySet([key.signing_key()])
    assert open_bundle(text, keys, live_keys_only=True).info.jti
    envelope["sig"] = _noncanonical(envelope["sig"])
    assert base64.b64decode(envelope["sig"]) == base64.b64decode(_envelope_of(text)["sig"])

    with pytest.raises(OfflineBundleInvalid):
        open_bundle(_armour_envelope(envelope), keys, live_keys_only=True)


def test_an_enc_with_non_zero_padding_bits_is_refused_even_when_validly_signed() -> None:
    key = MlDsaTestKey.generate()
    payload = json.dumps(_minimal_payload(), separators=(",", ":"))
    # Pick a payload whose base64 has padding, then spell it non-canonically and sign that.
    for extra in range(3):
        enc = base64.b64encode((payload + " " * extra).encode()).decode()
        if enc.endswith("="):
            break
    spelled = _noncanonical(enc)
    assert base64.b64decode(spelled) == base64.b64decode(enc)
    text = offline_bundle_armour(key, OFFLINE_BUNDLE_CONTEXT, spelled, "base64+ml-dsa-87")

    with pytest.raises(OfflineBundleInvalid):
        open_bundle(text, SigningKeySet([key.signing_key()]), live_keys_only=True)


def test_the_stored_signature_is_the_canonical_spelling() -> None:
    key = MlDsaTestKey.generate()
    text = offline_bundle_from_json(key, json.dumps(_minimal_payload()))
    opened = open_bundle(text, SigningKeySet([key.signing_key()]), live_keys_only=True)

    stored = _envelope_of(opened.canonical)

    assert stored["sig"] == _envelope_of(text)["sig"]
    assert base64.b64encode(base64.b64decode(stored["sig"])).decode() == stored["sig"]


def test_an_opened_bundle_cannot_be_built_without_its_canonical_text() -> None:
    import dataclasses

    from tamga.offline.bundle import OpenedBundle

    required = [
        f.name
        for f in dataclasses.fields(OpenedBundle)
        if f.default is dataclasses.MISSING and f.default_factory is dataclasses.MISSING
    ]

    assert "canonical" in required
