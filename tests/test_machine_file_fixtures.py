"""Machine-file verification against certificates the *server* produced.

⚠️ Crypto-bearing — changes here require a mandatory security-reviewer pass.

Every certificate under ``tests/fixtures/machine_files/`` came out of the server's own
``encode_machine_file`` and ``MachineResource`` serializer; none was produced by this SDK. See
that directory's README for why that distinction is the entire point of this module: offline
machine-file verification was broken here for two years while a green suite of round-trip tests
encoded certificates using the same wrong assumptions it then decoded them with.

Beside the API's conformance vector (``ml_dsa_vectors.json``), these files add encrypted and
expired variants from the server's real checkout encoder, all verified end to end. The tests
iterate ``manifest.json`` rather than naming fixtures. ML-DSA signing is randomised: they verify,
never compare signature bytes.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import pytest
from cryptography.exceptions import InvalidSignature, InvalidTag

from tamga.checkout.key_set import SigningKeySet
from tamga.checkout.license_file import LicenseFile, LicenseFileExpired
from tamga.checkout.machine_file import (
    PEM_HEADER,
    VALID_ALGORITHMS,
    MachineFile,
    MachineFileExpired,
)
from tamga.crypto.ml_dsa import key_id
from tamga.errors import SchemeNotSupportedError
from tamga.models.machine import HeartbeatStatus
from tamga.models.policy import LicenseScheme

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "machine_files"
MANIFEST: dict[str, dict[str, Any]] = json.loads(
    (FIXTURE_DIR / "manifest.json").read_text(encoding="utf-8")
)

ALL_FIXTURES = sorted(MANIFEST)
ENCRYPTED_FIXTURES = [n for n in ALL_FIXTURES if MANIFEST[n]["encrypted"]]
EXPIRED_FIXTURES = [n for n in ALL_FIXTURES if MANIFEST[n]["expired"]]
UNEXPIRED_FIXTURES = [n for n in ALL_FIXTURES if not MANIFEST[n]["expired"]]

#: The manifest names schemes by their server-side (Rust) variant; this SDK uses the wire string.
SERVER_SCHEME_TO_SDK = {"MlDsa87Sign": LicenseScheme.ML_DSA_87_SIGN}


def _entry(name: str) -> dict[str, Any]:
    return MANIFEST[name]


def _certificate(name: str) -> str:
    return (FIXTURE_DIR / _entry(name)["file"]).read_text(encoding="utf-8")


def _parse(name: str) -> MachineFile:
    return MachineFile.parse(_certificate(name))


def _public_key(name: str) -> bytes:
    return base64.b64decode(_entry(name)["public_key_b64"])


def _scheme(name: str) -> LicenseScheme:
    return SERVER_SCHEME_TO_SDK[_entry(name)["scheme"]]


def _secrets(name: str) -> dict[str, Any]:
    """The `license_key`/`fingerprint` HKDF inputs, empty for a plain file."""
    entry = _entry(name)
    if not entry["encrypted"]:
        return {}
    return {"license_key": entry["license_key"], "fingerprint": entry["fingerprint"]}


#: The generator issues every file at the same fixed instant, 2026-12-01T00:00:00Z. Each test
#: evaluates a file at that signed `iat` rather than at the wall clock, because the valid files
#: expire an hour after it; `_claims` asserts the claim.
FIXTURE_ISSUED_AT = 1796083200


def _claims(name: str) -> Any:
    """The file's signed claims, read by verifying it at the instant it was issued."""
    iat = FIXTURE_ISSUED_AT
    try:
        _, claims = _parse(name).verify_with_claims(
            _public_key(name), _scheme(name), now=iat, **_secrets(name)
        )
    except MachineFileExpired as expired:  # the *_plain_expired fixture: exp = iat - 3600
        claims = expired.claims
    assert claims is not None
    assert claims.iat == iat
    assert claims.kid == _entry(name)["kid"]
    return claims


def _rewrap(machine_file: MachineFile, *, header: str = PEM_HEADER, **overrides: str) -> str:
    """Re-wrap a parsed certificate as PEM, optionally changing an unsigned field."""
    cert = {
        "enc": machine_file.enc,
        "sig": base64.b64encode(machine_file.sig).decode("ascii"),
        "alg": machine_file.alg,
        **overrides,
    }
    body = base64.b64encode(json.dumps(cert).encode("utf-8")).decode("ascii")
    footer = header.replace("BEGIN", "END")
    return f"{header}\n{body}\n{footer}"


def test_manifest_and_fixture_directory_agree() -> None:
    on_disk = {p.name for p in FIXTURE_DIR.glob("*.machine")}
    in_manifest = {entry["file"] for entry in MANIFEST.values()}
    assert on_disk == in_manifest
    assert len(ALL_FIXTURES) == 3, "expected plain valid, encrypted valid and plain expired"


def test_every_manifest_scheme_is_mapped_and_every_kid_is_its_keys() -> None:
    for entry in MANIFEST.values():
        assert entry["scheme"] in SERVER_SCHEME_TO_SDK
        assert entry["kid"] == key_id(base64.b64decode(entry["public_key_b64"]))


@pytest.mark.parametrize("name", ALL_FIXTURES)
def test_parse_accepts_the_alg_the_server_emits(name: str) -> None:
    parsed = _parse(name)
    assert parsed.alg == _entry(name)["alg"]
    assert parsed.alg in VALID_ALGORITHMS


@pytest.mark.parametrize("name", ALL_FIXTURES)
def test_enc_shape_matches_the_encoding_prefix(name: str) -> None:
    """An encrypted `enc` is a dot-separated pair; a plain one is a single blob."""
    entry = _entry(name)
    parsed = _parse(name)
    assert ("." in parsed.enc) is entry["enc_is_dot_separated"]
    assert entry["enc_is_dot_separated"] is entry["encrypted"]
    if entry["encrypted"]:
        nonce_b64, _, cipher_b64 = parsed.enc.partition(".")
        assert len(base64.b64decode(nonce_b64, validate=True)) == 12
        assert len(base64.b64decode(cipher_b64, validate=True)) > 16


@pytest.mark.parametrize("name", UNEXPIRED_FIXTURES)
def test_valid_fixture_verifies_end_to_end_and_returns_the_machine(name: str) -> None:
    entry = _entry(name)
    machine = _parse(name).verify(
        _public_key(name), _scheme(name), now=FIXTURE_ISSUED_AT, **_secrets(name)
    )

    assert machine.fingerprint == entry["fingerprint"]
    assert str(machine.id) == entry["machine_id"]
    assert str(machine.license_id) == entry["license_id"]
    assert str(machine.policy_id) == entry["policy_id"]
    assert machine.owner_id is None
    assert machine.group_id is None
    assert machine.environment_id is None
    assert machine.heartbeat_status is HeartbeatStatus.NOT_STARTED
    assert machine.raw is not None
    assert machine.raw["meta"]["kid"] == entry["kid"]


@pytest.mark.parametrize("name", UNEXPIRED_FIXTURES)
@pytest.mark.parametrize("scheme", [None, LicenseScheme.ML_DSA_87_SIGN])
def test_every_verify_entry_point_yields_the_manifest_ids(
    name: str, scheme: LicenseScheme | None
) -> None:
    entry = _entry(name)
    secrets = _secrets(name)
    parsed = _parse(name)
    now = FIXTURE_ISSUED_AT

    with_claims, _ = parsed.verify_with_claims(_public_key(name), scheme, now=now, **secrets)
    assert str(with_claims.license_id) == entry["license_id"]

    key_set = SigningKeySet.from_public_keys([entry["public_key_b64"]])
    verified = parsed.verify_with_key_set(key_set, scheme, now=now, **secrets)
    assert str(verified.machine.policy_id) == entry["policy_id"]
    assert verified.key.kid == entry["kid"]
    assert verified.raw_payload["data"]["id"] == entry["machine_id"]


@pytest.mark.parametrize("name", EXPIRED_FIXTURES)
def test_expired_fixture_is_rejected_as_expired_not_as_forged(name: str) -> None:
    claims = _claims(name)
    assert claims.exp is not None
    with pytest.raises(MachineFileExpired) as excinfo:
        _parse(name).verify(_public_key(name), _scheme(name), now=claims.iat, **_secrets(name))
    assert excinfo.value.exp == claims.exp
    assert isinstance(excinfo.value, LicenseFileExpired)
    assert not isinstance(excinfo.value, InvalidSignature)


@pytest.mark.parametrize("name", EXPIRED_FIXTURES)
def test_expired_fixture_is_rejected_against_the_local_clock_too(name: str) -> None:
    with pytest.raises(MachineFileExpired):
        _parse(name).verify(_public_key(name), _scheme(name), **_secrets(name))


@pytest.mark.parametrize("name", UNEXPIRED_FIXTURES)
def test_unexpired_fixture_is_rejected_once_its_exp_has_passed(name: str) -> None:
    claims = _claims(name)
    assert claims.exp is not None
    with pytest.raises(MachineFileExpired):
        _parse(name).verify(_public_key(name), _scheme(name), now=claims.exp + 61, **_secrets(name))
    machine = _parse(name).verify(
        _public_key(name), _scheme(name), now=claims.exp + 1, **_secrets(name)
    )
    assert machine.fingerprint == _entry(name)["fingerprint"]


@pytest.mark.parametrize("name", ALL_FIXTURES)
def test_verify_with_claims_exposes_the_signed_claims(name: str) -> None:
    entry = _entry(name)
    claims = _claims(name)
    assert claims.kid == entry["kid"]
    assert claims.jti
    assert claims.exp is not None
    assert (claims.exp < claims.iat) is entry["expired"]


@pytest.mark.parametrize("name", ENCRYPTED_FIXTURES)
def test_wrong_fingerprint_or_license_key_fails_decryption(name: str) -> None:
    entry = _entry(name)
    now = FIXTURE_ISSUED_AT
    with pytest.raises(InvalidTag):
        _parse(name).verify(
            _public_key(name),
            _scheme(name),
            license_key=entry["license_key"],
            fingerprint="not-the-machine-this-was-issued-for",
            now=now,
        )
    with pytest.raises(InvalidTag):
        _parse(name).verify(
            _public_key(name),
            _scheme(name),
            license_key="TAMGA-NOT-THE-RIGHT-LICENSE-KEY",
            fingerprint=entry["fingerprint"],
            now=now,
        )


@pytest.mark.parametrize("name", ENCRYPTED_FIXTURES)
def test_encrypted_fixture_needs_both_hkdf_inputs(name: str) -> None:
    entry = _entry(name)
    parsed = _parse(name)
    with pytest.raises(ValueError, match="license_key and fingerprint"):
        parsed.verify(_public_key(name), _scheme(name), fingerprint=entry["fingerprint"])
    with pytest.raises(ValueError, match="license_key and fingerprint"):
        parsed.verify(_public_key(name), _scheme(name), license_key=entry["license_key"])


@pytest.mark.parametrize("name", ALL_FIXTURES)
def test_tampered_enc_fails_the_signature_before_any_decode(name: str) -> None:
    parsed = _parse(name)
    tampered = MachineFile(enc="!!! not base64 !!!", sig=parsed.sig, alg=parsed.alg)
    with pytest.raises(InvalidSignature):
        tampered.verify(_public_key(name), _scheme(name))


@pytest.mark.parametrize("name", ALL_FIXTURES)
def test_flipped_enc_byte_fails_the_signature(name: str) -> None:
    parsed = _parse(name)
    flipped = "B" if parsed.enc[0] != "B" else "C"
    tampered = MachineFile(enc=flipped + parsed.enc[1:], sig=parsed.sig, alg=parsed.alg)
    with pytest.raises(InvalidSignature):
        tampered.verify(_public_key(name), _scheme(name), **_secrets(name))


@pytest.mark.parametrize("name", ALL_FIXTURES)
def test_corrupted_alg_outside_the_closed_vocabulary_is_rejected(name: str) -> None:
    parsed = _parse(name)
    for alg in ("base64+not-a-real-alg", parsed.alg + "junk", "x" + parsed.alg, parsed.alg + "+v2"):
        with pytest.raises(ValueError, match="unsupported machine file algorithm"):
            MachineFile.parse(_rewrap(parsed, alg=alg))


@pytest.mark.parametrize("name", ALL_FIXTURES)
@pytest.mark.parametrize(
    "raw_scheme", ["ED25519_SIGN", "ECDSA_P256_SIGN", "ECDSA_P384_SIGN", "RSA_2048_JWT_RS256"]
)
def test_any_other_scheme_is_refused_before_any_crypto(name: str, raw_scheme: str) -> None:
    with pytest.raises(SchemeNotSupportedError):
        _parse(name).verify(_public_key(name), LicenseScheme(raw_scheme), **_secrets(name))


@pytest.mark.parametrize("name", ALL_FIXTURES)
def test_a_server_machine_file_is_never_a_licence_file(name: str) -> None:
    """The licence verifier uses the licence context whatever the (unsigned) label says."""
    with pytest.raises(ValueError, match="BEGIN LICENSE FILE"):
        LicenseFile.parse(_certificate(name))

    relabelled = LicenseFile.parse(_rewrap(_parse(name), header="-----BEGIN LICENSE FILE-----"))
    with pytest.raises(InvalidSignature):
        relabelled.verify(_public_key(name), _entry(name)["license_key"], FIXTURE_ISSUED_AT)


@pytest.mark.parametrize("name", ALL_FIXTURES)
def test_another_key_fails_verification(name: str) -> None:
    vectors = json.loads(
        (Path(__file__).parent / "fixtures" / "ml_dsa" / "ml_dsa_vectors.json").read_text()
    )
    other = base64.b64decode(vectors["key"]["public_key_spki_b64"])
    with pytest.raises(InvalidSignature):
        _parse(name).verify(other, _scheme(name), **_secrets(name))
