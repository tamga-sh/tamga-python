"""The ordered fallback within one source (contract 3.3, "Ordered fallback")."""

from __future__ import annotations

from collections.abc import Iterable

from tamga.fingerprint.hardware.model import ReadFailure, SourceFailure


def resolve(candidates: Iterable[str | ReadFailure]) -> str:
    """Pick the first usable candidate, skipping absent ones; the one implementation.

    ``candidates`` holds only the candidates that exist, each already judged: a
    normalised value, or the :class:`ReadFailure` that made it unusable. The first
    value wins; when none is usable the failure of the first existing candidate is
    raised (with its OS error number intact), and ``missing`` if none exists.
    """
    first: ReadFailure | None = None
    for candidate in candidates:
        if isinstance(candidate, ReadFailure):
            if first is None:
                first = candidate
            continue
        return candidate
    raise first if first is not None else ReadFailure(SourceFailure.MISSING)
