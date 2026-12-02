"""The ordered fallback within one source (contract 3.3, "Ordered fallback")."""

from __future__ import annotations

from collections.abc import Iterable

from tamga.fingerprint.hardware.model import SourceFailure


def first_usable(candidates: Iterable[str | SourceFailure]) -> str | SourceFailure:
    """Pick the first usable candidate, skipping absent ones.

    ``candidates`` holds only the candidates that exist, each already judged: a
    normalised value or its reason. The first value wins; when none is usable the
    reason is that of the first existing candidate, and ``missing`` if none exists.
    """
    first_reason: SourceFailure | None = None
    for candidate in candidates:
        # SourceFailure is itself a str subclass, so it must be tested first.
        if not isinstance(candidate, SourceFailure):
            return candidate
        if first_reason is None:
            first_reason = candidate
    return first_reason if first_reason is not None else SourceFailure.MISSING
