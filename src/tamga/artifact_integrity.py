"""Streamed, size- and checksum-verified delivery of an artifact's bytes."""

from __future__ import annotations

import base64
import binascii
import contextlib
import hashlib
import os
import tempfile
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


def copy_verified(chunks: Iterable[bytes], sink: BinaryIO, artifact: ArtifactResource) -> int:
    """Write ``chunks`` to ``sink``, then check size and checksum. Returns the byte count.

    A published checksum or size is enforced; an artifact with neither is copied
    unverified, so callers that must not accept that check ``expected_digest`` first.

    Raises:
        tamga.errors.ArtifactIntegrityError: On a mismatch or an unusable checksum.
    """
    expected = expected_digest(artifact) if artifact.checksum else None
    hasher = hashlib.new(expected[0]) if expected else None
    size = artifact.filesize
    received = 0
    for chunk in chunks:
        received += len(chunk)
        if size is not None and received > size:
            raise _fail(artifact, "size-mismatch", f"should be {size} bytes, received more")
        if hasher is not None:
            hasher.update(chunk)
        sink.write(chunk)
    if size is not None and received != size:
        raise _fail(artifact, "size-mismatch", f"should be {size} bytes, received {received}")
    if expected is not None and hasher is not None and hasher.digest() != expected[1]:
        raise _fail(artifact, "checksum-mismatch", "does not match its published checksum")
    return received


def write_file_verified(
    chunks: Iterable[bytes], path: str | os.PathLike[str], artifact: ArtifactResource
) -> int:
    """``copy_verified`` into ``path``, which appears (or is replaced) only on success."""
    target = Path(path)
    handle, temp = tempfile.mkstemp(dir=target.parent, prefix=f".{target.name}.", suffix=".part")
    try:
        with os.fdopen(handle, "wb") as sink:
            received = copy_verified(chunks, sink, artifact)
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
    start = sink.tell() if sink.seekable() else None
    try:
        return copy_verified(chunks, sink, artifact)
    except BaseException:
        if start is not None:
            sink.seek(start)
            sink.truncate()
        raise
