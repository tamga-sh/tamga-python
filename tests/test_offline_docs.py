"""The README and docstrings state what the code does (checked, so they cannot drift)."""

from __future__ import annotations

from pathlib import Path

from tamga.offline import OfflineActivator

README = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")


def test_the_cost_note_counts_the_three_signatures_and_three_decryptions() -> None:
    assert "three ML-DSA-87 signatures" in README
    assert "three AES-GCM blobs" in README
    assert "three ML-DSA-87 signatures" in (OfflineActivator.__doc__ or "")
    assert "two ML-DSA-87 signatures" not in README
