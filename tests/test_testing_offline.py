"""``tamga.testing`` offline bundle builder: round-trips through the production opener."""

from __future__ import annotations

import base64
import json

import pytest

from tamga.checkout.key_set import SigningKeySet
from tamga.crypto.ml_dsa import LICENSE_FILE_CONTEXT
from tamga.offline.bundle import open_bundle
from tamga.offline.errors import OfflineBundleInvalid
from tamga.offline.request import RequestKind
from tamga.testing import (
    MlDsaTestKey,
    OfflineBundleParams,
    build_offline_bundle,
    offline_bundle_armour,
    offline_bundle_from_json,
    offline_bundle_payload,
)
from tests.offline_flow import Flow


def request_text(flow: Flow, kind: RequestKind = RequestKind.ACTIVATE) -> str:
    activator = flow.activator()
    if kind is RequestKind.ACTIVATE:
        return activator.create_request(kind).text
    flow.activate(activator)
    return activator.create_request(kind).text


def test_a_built_bundle_opens_and_echoes_the_request() -> None:
    flow = Flow()
    text = request_text(flow)
    params = OfflineBundleParams.answering(flow.key, text, iat=1_800_000_000)

    opened = open_bundle(
        build_offline_bundle(flow.key, params),
        SigningKeySet([flow.key.signing_key()]),
        live_keys_only=True,
    )

    assert opened.info.kind is RequestKind.ACTIVATE
    assert opened.info.request_nonce == params.request_nonce
    assert opened.info.request_digest == params.request_digest
    assert opened.info.jti == params.jti
    assert opened.fingerprint == params.fingerprint
    assert opened.info.exp == params.machine["meta"]["exp"]


def test_a_renew_request_is_answered_with_a_renew_bundle() -> None:
    flow = Flow()
    params = OfflineBundleParams.answering(flow.key, request_text(flow, RequestKind.RENEW))

    assert params.kind == "renew"


def test_a_deactivation_receipt_has_no_answer() -> None:
    flow = Flow()
    activator = flow.activator()
    flow.activate(activator)
    receipt = activator.create_deactivation_receipt()

    with pytest.raises(ValueError, match="deactivate"):
        OfflineBundleParams.answering(flow.key, receipt.request.text)


def test_a_non_request_text_is_refused() -> None:
    with pytest.raises(ValueError, match="tor1"):
        OfflineBundleParams.answering(MlDsaTestKey.generate(), "not-a-request")


def test_the_bundle_exp_can_be_overridden_or_removed_and_changes_are_copies() -> None:
    flow = Flow()
    params = OfflineBundleParams.answering(flow.key, request_text(flow), iat=100, ttl=None)

    assert offline_bundle_payload(flow.key, params)["meta"].get("exp") is None
    changed = params.with_changes(bundle_exp=500)
    assert offline_bundle_payload(flow.key, changed)["meta"]["exp"] == 500
    assert params.bundle_exp is not changed.bundle_exp


def test_the_armour_is_wrapped_at_sixty_four_columns() -> None:
    key = MlDsaTestKey.generate()
    text = offline_bundle_from_json(key, json.dumps({"x": "y" * 300}))

    lines = text.split("\n")
    assert lines[0] == "-----BEGIN TAMGA OFFLINE BUNDLE-----"
    assert lines[-1] == "-----END TAMGA OFFLINE BUNDLE-----"
    assert all(len(line) == 64 for line in lines[1:-2])
    assert 0 < len(lines[-2]) <= 64


def test_raw_bytes_are_signed_exactly_as_given() -> None:
    key = MlDsaTestKey.generate()
    text = offline_bundle_from_json(key, b'{"a":1,"a":2}')
    body = "".join(text.split("\n")[1:-1])
    envelope = json.loads(base64.b64decode(body))

    assert base64.b64decode(envelope["enc"]) == b'{"a":1,"a":2}'
    assert envelope["alg"] == "base64+ml-dsa-87"


def test_another_context_or_alg_makes_a_bundle_no_verifier_accepts() -> None:
    flow = Flow()
    params = OfflineBundleParams.answering(flow.key, request_text(flow))
    enc = base64.b64encode(json.dumps(offline_bundle_payload(flow.key, params)).encode()).decode()
    keys = SigningKeySet([flow.key.signing_key()])

    for context, alg in (
        (LICENSE_FILE_CONTEXT, "base64+ml-dsa-87"),
        (b"tamga/offline-bundle/v1", "x"),
    ):
        with pytest.raises(OfflineBundleInvalid):
            open_bundle(
                offline_bundle_armour(flow.key, context, enc, alg), keys, live_keys_only=True
            )
