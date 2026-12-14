"""``SigningKeySet.from_public_keys`` can pin retired keys by hand."""

from __future__ import annotations

import pytest

from tamga.checkout.key_set import SigningKeySet
from tamga.models.signing_key import ACTIVE_STATUS, RETIRED_STATUS
from tamga.testing import MlDsaTestKey


def test_retired_keys_are_marked_retired_and_the_rest_active() -> None:
    live, old = MlDsaTestKey.generate(), MlDsaTestKey.generate()

    keys = SigningKeySet.from_public_keys(
        [live.signing_key().public_key], retired=[old.signing_key().public_key]
    )

    assert [k.status for k in keys] == [ACTIVE_STATUS, RETIRED_STATUS]
    assert keys.kids == (live.kid, old.kid)


def test_a_retired_entry_that_is_not_a_key_is_refused_with_its_index() -> None:
    live, old = MlDsaTestKey.generate(), MlDsaTestKey.generate()

    with pytest.raises(ValueError, match="retired signing key at index 1"):
        SigningKeySet.from_public_keys(
            [live.signing_key().public_key], retired=[old.signing_key().public_key, "bad"]
        )


def test_the_default_still_marks_every_key_active() -> None:
    key = MlDsaTestKey.generate()

    assert [k.status for k in SigningKeySet.from_public_keys([key.signing_key().public_key])] == [
        ACTIVE_STATUS
    ]
