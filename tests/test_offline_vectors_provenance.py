"""The vendored offline vectors are the API repository's files, byte for byte (A13)."""

from __future__ import annotations

import hashlib
import re

import pytest

from tests.offline_support import FIXTURES, load_vectors

PROVENANCE = (FIXTURES / "PROVENANCE.md").read_text(encoding="utf-8")
ROW = re.compile(r"\| `(?P<name>[^`]+)` \| [^|]+ \| `(?P<sha>[0-9a-f]{64})` \|")
FILES = (
    "offline-request-v1.json",
    "offline-bundle-v1.json",
    "server-minted/activate_valid.req",
    "server-minted/activate_valid.tamga",
    "server-minted/manifest.json",
    "server-minted/renew_older_than_activation.req",
    "server-minted/renew_older_than_activation.tamga",
    "server-minted/renew_valid.req",
    "server-minted/renew_valid.tamga",
)


def pinned() -> dict[str, str]:
    return {m["name"]: m["sha"] for m in ROW.finditer(PROVENANCE)}


@pytest.mark.parametrize("name", FILES)
def test_every_vendored_file_matches_the_hash_pinned_in_provenance(name: str) -> None:
    digest = hashlib.sha256((FIXTURES / name).read_bytes()).hexdigest()

    assert pinned()[name] == digest


def test_provenance_names_the_source_repository_branch_and_commit() -> None:
    assert "tamga-api-internal" in PROVENANCE
    assert re.search(r"\*\*Commit:\*\* `[0-9a-f]{40}`", PROVENANCE)
    assert re.search(r"\*\*Branch:\*\* `[^`]+`", PROVENANCE)
    assert set(pinned()) == set(FILES)


def test_the_vector_files_are_not_empty_and_carry_every_documented_case() -> None:
    requests = load_vectors("offline-request-v1.json")["cases"]
    bundles = load_vectors("offline-bundle-v1.json")["cases"]

    assert len(requests) == 75
    assert len(bundles) == 27
    assert all("name" in c and "expect" in c for c in [*requests, *bundles])
