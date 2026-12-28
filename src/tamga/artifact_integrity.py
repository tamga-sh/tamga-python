"""Streamed, size- and checksum-verified delivery of an artifact's bytes."""

from __future__ import annotations

import base64
import binascii
import contextlib
import hashlib
import io
import os
import secrets
import stat
from collections.abc import Iterable
from pathlib import Path
from typing import BinaryIO

from tamga.errors import ArtifactIntegrityError
from tamga.models.artifact import ArtifactResource

_HASHES = {32: hashlib.sha256, 48: hashlib.sha384, 64: hashlib.sha512}


def _fail(artifact: ArtifactResource, kind: str, detail: str) -> ArtifactIntegrityError:
    return ArtifactIntegrityError(kind=kind, detail=f"artifact {artifact.id} {detail}")


def expected_digest(artifact: ArtifactResource) -> tuple[str, bytes]:
    """The ``hashlib`` name and raw digest published for ``artifact``.

    The server publishes hex or base64; the algorithm follows from the length.

    Raises:
        tamga.errors.ArtifactIntegrityError: ``checksum-missing`` or
            ``checksum-unsupported``.
    """
    checksum = artifact.checksum
    if not checksum:
        raise _fail(artifact, "checksum-missing", "has no published checksum to verify against")
    unpadded = checksum.rstrip("=")
    digest = b""
    try:
        if all(c in "0123456789abcdefABCDEF" for c in unpadded):
            digest = bytes.fromhex(checksum)
        else:
            digest = base64.b64decode(unpadded + "=" * (-len(unpadded) % 4), validate=True)
    except (ValueError, binascii.Error):
        digest = b""
    hasher = _HASHES.get(len(digest))
    if hasher is None:
        raise _fail(
            artifact,
            "checksum-unsupported",
            "has a checksum that is not SHA-256, SHA-384 or SHA-512",
        )
    return hasher().name, digest


class DownloadedBytes(bytes):
    """The bytes of an artifact, as ``ArtifactsClient.download`` returns them.

    Attributes:
        verified: ``True`` when the bytes matched a published checksum. ``False``
            when the artifact publishes none, or one in an algorithm the SDK
            cannot verify.
    """

    verified: bool


def _write_all(sink: BinaryIO, chunk: bytes) -> None:
    """A raw sink may write only part of what it is given.

    ``None`` from anything but a raw stream is a writer that reports no count and
    took everything; a raw stream means it would have blocked.
    """
    view = memoryview(chunk)
    while view:
        written = sink.write(view)
        if written is None and not isinstance(sink, io.RawIOBase):
            return
        if written is None or written <= 0:
            raise OSError("the destination accepted no bytes")
        view = view[written:]


def copy_verified(
    chunks: Iterable[bytes],
    sink: BinaryIO,
    artifact: ArtifactResource,
    *,
    expected: tuple[str, bytes] | None = None,
) -> int:
    """Write ``chunks`` to ``sink``, then check size and checksum. Returns the byte count.

    ``expected`` is what ``expected_digest`` returned; without it only a
    published size is enforced.

    Raises:
        tamga.errors.ArtifactIntegrityError: On a mismatch.
        OSError: If ``sink`` stops accepting bytes.
    """
    hasher = hashlib.new(expected[0]) if expected else None
    size = artifact.filesize
    received = 0
    for chunk in chunks:
        received += len(chunk)
        if size is not None and received > size:
            raise _fail(artifact, "size-mismatch", f"should be {size} bytes, received more")
        if hasher is not None:
            hasher.update(chunk)
        _write_all(sink, chunk)
    if size is not None and received != size:
        raise _fail(artifact, "size-mismatch", f"should be {size} bytes, received {received}")
    if expected is not None and hasher is not None and hasher.digest() != expected[1]:
        raise _fail(artifact, "checksum-mismatch", "does not match its published checksum")
    return received


def write_file_verified(
    chunks: Iterable[bytes], path: str | os.PathLike[str], artifact: ArtifactResource
) -> int:
    """``copy_verified`` into ``path``, which appears (or is replaced) only on success.

    A new file gets the umask's default mode; a replaced one keeps its mode.
    """
    expected = expected_digest(artifact)
    target = Path(path)
    temp = target.parent / f".{target.name}.{secrets.token_hex(8)}.part"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    handle = os.open(temp, flags, 0o666)
    try:
        with os.fdopen(handle, "wb") as sink:
            with contextlib.suppress(FileNotFoundError):
                os.chmod(temp, stat.S_IMODE(os.stat(target).st_mode))
            received = copy_verified(chunks, sink, artifact, expected=expected)
            sink.flush()
            os.fsync(sink.fileno())
        os.replace(temp, target)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temp)
        raise
    return received


def write_stream_verified(
    chunks: Iterable[bytes], sink: BinaryIO, artifact: ArtifactResource
) -> int:
    """``copy_verified`` into a caller's stream; a seekable one is truncated back on failure."""
    expected = expected_digest(artifact)
    start = sink.tell() if sink.seekable() else None
    try:
        return copy_verified(chunks, sink, artifact, expected=expected)
    except BaseException:
        if start is not None:
            sink.seek(start)
            sink.truncate()
        raise
