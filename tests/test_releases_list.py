"""Release list and get, the upgrade check's ``package``, and the artifact's release id."""

from __future__ import annotations

from collections.abc import Callable
from uuid import UUID

import httpx
import pytest

from tamga.client import TamgaClient
from tamga.errors import UnknownTamgaError

PRODUCT = UUID("018f2f3a-0000-7000-8000-000000000030")
RELEASE = UUID("018f2f3a-0000-7000-8000-000000000031")
ARTIFACT = UUID("018f2f3a-0000-7000-8000-000000000032")

Factory = Callable[[Callable[[httpx.Request], httpx.Response]], TamgaClient]


def _release() -> dict[str, object]:
    return {
        "id": str(RELEASE),
        "type": "releases",
        "attributes": {
            "productId": str(PRODUCT),
            "version": "1.3.0",
            "channel": "stable",
            "status": "PUBLISHED",
        },
    }


def test_list_sends_filters_and_reads_page_meta(make_client: Factory) -> None:
    sent: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        meta = {"page": {"number": 2, "size": 10, "total": 11, "totalPages": 2}}
        return httpx.Response(200, json={"data": [_release()], "meta": meta})

    page = make_client(handler).releases.list(
        page_number=2, page_size=10, product_id=PRODUCT, channel="stable", status="PUBLISHED"
    )

    assert sent[0].url.path.endswith("/releases")
    assert dict(sent[0].url.params) == {
        "page[number]": "2",
        "page[size]": "10",
        "filter[product]": str(PRODUCT),
        "filter[channel]": "stable",
        "filter[status]": "PUBLISHED",
    }
    assert (page.total, page.total_pages, page.items[0].version) == (11, 2, "1.3.0")


def test_list_without_filters_sends_only_pagination(make_client: Factory) -> None:
    sent: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return httpx.Response(200, json={"data": []})

    assert make_client(handler).releases.list().items == []
    assert dict(sent[0].url.params) == {"page[number]": "1", "page[size]": "100"}


def test_get_reads_one_release(make_client: Factory) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path.endswith(f"/releases/{RELEASE}")
        return httpx.Response(200, json={"data": _release()})

    assert make_client(handler).releases.get(RELEASE).product_id == PRODUCT


def test_upgrade_check_sends_package(make_client: Factory) -> None:
    sent: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return httpx.Response(204)

    result = make_client(handler).releases.check_for_upgrade(
        product_id=PRODUCT,
        platform="linux/amd64",
        filetype="oci",
        version="1.2.0",
        constraint=">=1.0.0",
        package="api",
    )

    assert result is None
    assert sent[0].url.params["package"] == "api"
    assert sent[0].url.params["constraint"] == ">=1.0.0"


@pytest.mark.parametrize("attributes", [{"releaseId": str(RELEASE)}, {}])
def test_artifact_carries_its_release_id(make_client: Factory, attributes: dict[str, str]) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        data = {
            "id": str(ARTIFACT),
            "type": "artifacts",
            "attributes": {"filename": "a.bin", "status": "UPLOADED", **attributes},
        }
        return httpx.Response(200, json={"data": data})

    artifact = make_client(handler).artifacts.get(ARTIFACT)

    assert artifact.release_id == (RELEASE if attributes else None)


@pytest.mark.parametrize(
    ("status", "code"),
    [(409, "ARTIFACT_NOT_READY"), (400, "INVALID_QUERY"), (415, "UNSUPPORTED_MEDIA_TYPE")],
)
def test_an_unmodelled_code_keeps_status_code_and_detail(
    make_client: Factory, status: int, code: str
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        error = {"status": str(status), "code": code, "detail": "why"}
        return httpx.Response(status, json={"errors": [error]})

    with pytest.raises(UnknownTamgaError) as raised:
        make_client(handler).releases.get(RELEASE)

    assert (raised.value.status, raised.value.code, raised.value.detail) == (status, code, "why")
