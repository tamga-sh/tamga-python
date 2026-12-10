"""The strict JSON loader used for envelopes that arrive before anything is authenticated.

Internal helper module — not part of the public API. ``json.loads`` accepts
duplicate object keys (the last one wins) and the non-standard ``NaN``,
``Infinity`` and ``-Infinity`` constants. Two parsers can disagree on which of
two duplicated keys counts, so a duplicated key in an envelope is a way to show
one value to one reader and another to the next; both are refused here.
"""

from __future__ import annotations

import json
from typing import Any


class DuplicateKeyError(ValueError):
    """A JSON object repeats one of its keys."""


def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise DuplicateKeyError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _reject_constant(name: str) -> object:
    raise ValueError(f"non-standard JSON constant {name!r}")


def loads_strict(content: bytes | str) -> object:
    """Parse JSON, refusing duplicate keys at every level and ``NaN``/``Infinity``.

    Args:
        content: The JSON text.

    Returns:
        The parsed value.

    Raises:
        DuplicateKeyError: If any object repeats a key.
        ValueError: If the text is not valid JSON, is not UTF-8, uses a
            non-standard constant, or holds an integer longer than Python's
            string-conversion limit.
        RecursionError: If the nesting is deeper than the interpreter allows.
    """
    return json.loads(
        content, object_pairs_hook=_reject_duplicates, parse_constant=_reject_constant
    )
