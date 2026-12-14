"""Shared helpers of the offline-activation tests."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

FIXTURES = Path(__file__).parent / "fixtures" / "offline"


def load_vectors(name: str) -> dict[str, Any]:
    """One of the vendored server vector files."""
    loaded = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    assert isinstance(loaded, dict)
    return loaded
