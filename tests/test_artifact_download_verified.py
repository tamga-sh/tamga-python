"""Verified, streamed artifact downloads."""

from __future__ import annotations

import base64
import hashlib
import io
import stat
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any, BinaryIO, cast
from uuid import UUID

import httpx
import pytest

from tamga import ArtifactDownloadError, ArtifactIntegrityError, TamgaClient, TamgaConfig

ARTIFACT = UUID("018f2f3a-0000-7000-8000-0000000000a1")
PAYLOAD = b"0123456789abcdef" * 8192
SHA256 = hashlib.sha256(PAYLOAD).hexdigest()
URL = "https://storage.example.com/a1?X-Amz-Signature=deadbeef"


def _client(
    checksum: str | None = SHA256,
    filesize: int | None = len(PAYLOAD),
    storage: Any = None,
    seen: list[httpx.Request] | None = None,
) -> TamgaClient:
    def handler(request: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(request)
        if request.url.host == "api.tamga.sh":
            attributes = {
                "filename": "a.bin",
                "status": "UPLOADED",
                "checksum": checksum,
                "filesize": filesize,
                "redirectUrl": URL,
            }
            return httpx.Response(
                200,
                json={"data": {"id": str(ARTIFACT), "type": "artifacts", "attributes": attributes}},
            )
        if storage is not None:
            response: httpx.Response = storage(request)
            return response
        return httpx.Response(200, content=PAYLOAD)

    return TamgaClient(
        TamgaConfig(account_id="acc", host="api.tamga.sh", environment="staging"),
        transport=httpx.MockTransport(handler),
    )


@pytest.mark.parametrize(
    "checksum",
    [
        SHA256,
        SHA256.upper(),
        base64.b64encode(hashlib.sha256(PAYLOAD).digest()).decode(),
        hashlib.sha384(PAYLOAD).hexdigest(),
        base64.b64encode(hashlib.sha512(PAYLOAD).digest()).decode().rstrip("="),
    ],
)
def test_download_to_a_path_verifies_and_replaces(tmp_path: Path, checksum: str) -> None:
    target = tmp_path / "a.bin"
    target.write_bytes(b"old")
    seen: list[httpx.Request] = []

    with _client(checksum, seen=seen) as client:
        artifact = client.artifacts.download_to(ARTIFACT, target)

    assert target.read_bytes() == PAYLOAD
    assert artifact.id == ARTIFACT
    assert [p.name for p in tmp_path.iterdir()] == ["a.bin"]
    assert "tamga-environment" not in seen[1].headers
    assert "authorization" not in seen[1].headers


@pytest.mark.parametrize(
    ("checksum", "filesize", "kind"),
    [
        (hashlib.sha256(b"other").hexdigest(), len(PAYLOAD), "checksum-mismatch"),
        (SHA256, len(PAYLOAD) + 1, "size-mismatch"),
        (SHA256, 10, "size-mismatch"),
        (None, len(PAYLOAD), "checksum-missing"),
        ("d41d8cd98f00b204e9800998ecf8427e", len(PAYLOAD), "checksum-unsupported"),
        ("not a checksum!", len(PAYLOAD), "checksum-unsupported"),
    ],
)
def test_a_failed_download_leaves_the_existing_file(
    tmp_path: Path, checksum: str | None, filesize: int, kind: str
) -> None:
    target = tmp_path / "a.bin"
    target.write_bytes(b"old")

    with _client(checksum, filesize) as client, pytest.raises(ArtifactIntegrityError) as caught:
        client.artifacts.download_to(ARTIFACT, target)

    assert caught.value.kind == kind
    assert target.read_bytes() == b"old"
    assert [p.name for p in tmp_path.iterdir()] == ["a.bin"]


def test_an_interrupted_download_leaves_nothing_and_hides_the_url(tmp_path: Path) -> None:
    def broken() -> Iterator[bytes]:
        yield PAYLOAD[:100]
        raise httpx.ReadError(f"connection lost at {URL}")

    with (
        _client(storage=lambda _r: httpx.Response(200, content=broken())) as client,
        pytest.raises(httpx.ReadError) as caught,
    ):
        client.artifacts.download_to(ARTIFACT, tmp_path / "a.bin")

    assert list(tmp_path.iterdir()) == []
    assert "deadbeef" not in str(caught.value)


def test_a_seekable_stream_is_truncated_back_on_failure() -> None:
    sink = io.BytesIO()
    sink.write(b"prefix")

    with _client("0" * 64) as client, pytest.raises(ArtifactIntegrityError):
        client.artifacts.download_to(ARTIFACT, sink)

    assert sink.getvalue() == b"prefix"
    with _client() as client:
        client.artifacts.download_to(ARTIFACT, sink)
    assert sink.getvalue() == b"prefix" + PAYLOAD


def test_download_returns_only_verified_bytes() -> None:
    with _client() as client:
        downloaded = client.artifacts.download(ARTIFACT)
    assert downloaded == PAYLOAD and downloaded.verified
    with _client("0" * 64) as client, pytest.raises(ArtifactIntegrityError):
        client.artifacts.download(ARTIFACT)


@pytest.mark.parametrize("checksum", [None, "", "d41d8cd98f00b204e9800998ecf8427e"])
def test_download_refuses_an_unverifiable_artifact_before_fetching(checksum: str | None) -> None:
    fetched: list[httpx.Request] = []

    def storage(request: httpx.Request) -> httpx.Response:
        fetched.append(request)
        return httpx.Response(200, content=PAYLOAD)

    with _client(checksum, storage=storage) as client, pytest.raises(ArtifactIntegrityError):
        client.artifacts.download(ARTIFACT)
    assert fetched == []


def test_a_redirect_from_storage_is_an_error_and_is_not_followed() -> None:
    fetched: list[str] = []

    def storage(request: httpx.Request) -> httpx.Response:
        fetched.append(str(request.url))
        return httpx.Response(302, headers={"location": "https://elsewhere.example/a.bin"})

    with _client(storage=storage) as client, pytest.raises(ArtifactDownloadError, match="302"):
        client.artifacts.download(ARTIFACT)
    assert len(fetched) == 1


def test_a_storage_refusal_writes_nothing(tmp_path: Path) -> None:
    with (
        _client(storage=lambda _r: httpx.Response(403)) as client,
        pytest.raises(ArtifactDownloadError, match="403"),
    ):
        client.artifacts.download_to(ARTIFACT, tmp_path / "a.bin")
    assert list(tmp_path.iterdir()) == []


class ShortSink(io.RawIOBase):
    """Accepts at most ``limit`` bytes per call, like an unbuffered file or pipe."""

    def __init__(self, limit: int | None) -> None:
        self.data = bytearray()
        self.limit = limit

    def writable(self) -> bool:
        return True

    def write(self, chunk: Any) -> int | None:
        if self.limit is None:
            return None
        part = bytes(chunk[: self.limit])
        self.data += part
        return len(part)


def test_a_short_writing_sink_receives_every_byte() -> None:
    sink = ShortSink(1000)
    with _client() as client:
        client.artifacts.download_to(ARTIFACT, cast(BinaryIO, sink))
    assert bytes(sink.data) == PAYLOAD


@pytest.mark.parametrize("limit", [None, 0])
def test_a_sink_that_accepts_nothing_fails(limit: int | None) -> None:
    with _client() as client, pytest.raises(OSError, match="accepted no bytes"):
        client.artifacts.download_to(ARTIFACT, cast(BinaryIO, ShortSink(limit)))


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes")
def test_the_file_mode_is_kept_or_follows_the_umask(tmp_path: Path) -> None:
    existing = tmp_path / "tool"
    existing.write_bytes(b"old")
    existing.chmod(0o755)
    reference = tmp_path / "reference"
    reference.touch()

    with _client() as client:
        client.artifacts.download_to(ARTIFACT, existing)
        client.artifacts.download_to(ARTIFACT, tmp_path / "new")

    assert stat.S_IMODE(existing.stat().st_mode) == 0o755
    assert (tmp_path / "new").stat().st_mode == reference.stat().st_mode


def test_a_writer_that_returns_no_count_gets_every_byte() -> None:
    class Writer:
        def __init__(self) -> None:
            self.data = bytearray()

        def write(self, chunk: Any) -> None:
            self.data += bytes(chunk)

        def seekable(self) -> bool:
            return False

    sink = Writer()
    with _client() as client:
        client.artifacts.download_to(ARTIFACT, cast(BinaryIO, sink))
    assert bytes(sink.data) == PAYLOAD
