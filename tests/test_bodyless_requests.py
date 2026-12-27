"""A request without a body must not claim a content type: the server answers `400` to that."""

from __future__ import annotations

from collections.abc import Callable
from uuid import UUID

import httpx
import pytest

from tamga.client import TamgaClient
from tamga.errors import TamgaError

_ID = UUID("018f2f3a-0000-7000-8000-000000000020")


@pytest.mark.parametrize(
    "call",
    [
        lambda client: client.licenses.validate_by_id(_ID),
        lambda client: client.entitlements.increment_entitlement_usage(_ID, _ID),
        lambda client: client.entitlements.decrement_entitlement_usage(_ID, _ID),
    ],
    ids=["validate", "increment", "decrement"],
)
def test_bodyless_post_has_no_content_type(
    make_client: Callable[[Callable[[httpx.Request], httpx.Response]], TamgaClient],
    call: Callable[[TamgaClient], object],
) -> None:
    sent: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return httpx.Response(404, json={"errors": []})

    with pytest.raises(TamgaError):
        call(make_client(handler))

    assert sent[0].content == b""
    assert "content-type" not in sent[0].headers
