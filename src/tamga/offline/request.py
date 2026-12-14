"""The activation request (``tor1``): what a device shows as a QR code or writes to a file.

The text is ``"tor1." + base64url_nopad(payload_json)``. The payload is built member by
member in the contract's order, never from a sorted map: the order is part of the wire
contract and the server hashes the text exactly as transmitted (``request_digest``).

Every rule the server enforces on a request is mirrored here, so a request that this module
builds is a request the page accepts: the 1536-byte cap, the free-text rule (non-empty,
within its byte bound, not whitespace-only, none of the Unicode categories Cc, Cf, Zl, Zp),
canonical lower-case UUIDs, a 32-byte canonical nonce and the per-kind id rules.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import unicodedata
from dataclasses import dataclass, field
from enum import Enum

from tamga.offline.errors import InvalidOfflineRequest, OfflineRequestTooLarge

REQUEST_PREFIX = "tor1."
"""Every request text starts with this."""

MAX_REQUEST_BYTES = 1536
"""The whole text, prefix included, at most this long so the page URL fits a QR code."""

NONCE_BYTES = 32
"""The nonce is this many CSPRNG bytes before encoding."""

_MAX_FINGERPRINT_BYTES = 255
_MAX_SDK_BYTES = 64
_MAX_LABEL_BYTES = 64
_MAX_MACHINE_TEXT_BYTES = 255
_MAX_CORES = 2**31 - 1
_MAX_BIG = 2**63 - 1
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_NONCE = re.compile(r"[A-Za-z0-9_-]{43}")

# Unicode White_Space, as the server's check reads it.
_WHITE_SPACE = frozenset(
    [
        *range(0x09, 0x0E),
        0x20,
        0x85,
        0xA0,
        0x1680,
        *range(0x2000, 0x200B),
        0x2028,
        0x2029,
        0x202F,
        0x205F,
        0x3000,
    ]
)

# Code points of general category Cf (format) as of Unicode 15.0, the categories the server
# rejects. The interpreter's own table is consulted as well; this list keeps the answer the
# same on an older interpreter whose Unicode database predates a character.
_FORMAT = (
    (0x00AD, 0x00AD),
    (0x0600, 0x0605),
    (0x061C, 0x061C),
    (0x06DD, 0x06DD),
    (0x070F, 0x070F),
    (0x0890, 0x0891),
    (0x08E2, 0x08E2),
    (0x180E, 0x180E),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x2064),
    (0x2066, 0x206F),
    (0xFEFF, 0xFEFF),
    (0xFFF9, 0xFFFB),
    (0x110BD, 0x110BD),
    (0x110CD, 0x110CD),
    (0x13430, 0x1343F),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0001, 0xE0001),
    (0xE0020, 0xE007F),
)


class RequestKind(str, Enum):
    """What an offline request asks for. Values are the wire spellings."""

    ACTIVATE = "activate"
    """First activation of this device, or recovery of a lost state."""
    RENEW = "renew"
    """A fresh bundle for an installed one."""
    DEACTIVATE = "deactivate"
    """Hand the seat back."""

    def __str__(self) -> str:
        """Return the wire spelling."""
        return self.value


@dataclass(frozen=True)
class MachineInfo:
    """Optional facts about the machine, copied onto the machine the server creates.

    Unset members are omitted from the request, never sent as ``null``. ``memory`` and
    ``disk`` are **megabytes**, as on the online API.

    Attributes:
        name: A display name.
        hostname: The host name.
        platform: The platform, for example ``linux``.
        cores: CPU core count (fits a signed 32-bit integer).
        memory: Memory in megabytes (fits a signed 64-bit integer).
        disk: Disk in megabytes (fits a signed 64-bit integer).
    """

    name: str | None = None
    hostname: str | None = None
    platform: str | None = None
    cores: int | None = None
    memory: int | None = None
    disk: int | None = None


@dataclass(frozen=True)
class OfflineRequest:
    """A request ready to be carried to the offline activation page.

    Attributes:
        kind: What it asks for.
        text: The ``tor1.`` text, to show as a QR code or paste into the page.
        file_name: The suggested ``.req`` file name.
        file_bytes: The ``.req`` file: the text plus one newline.
        url: ``<page_base_url>/<account_id>/activate#r=<text>``, only when the activator
            was given a page base URL. The request travels in the fragment so no server,
            proxy or ``Referer`` header ever sees it.
        nonce: The request's nonce (base64url, 32 bytes).
        digest: Lower-case hex SHA-256 of :attr:`text`.
    """

    kind: RequestKind
    text: str = field(repr=False)
    file_name: str
    file_bytes: bytes = field(repr=False)
    url: str | None
    nonce: str = field(repr=False)
    digest: str


@dataclass(frozen=True)
class RequestFields:
    """Everything :func:`encode_request` turns into a request text.

    Attributes:
        kind: The kind of request.
        account_id: Lower-case canonical UUID text.
        product_id: Lower-case canonical UUID text.
        license_id: The licence, or ``None`` (sent as ``null``).
        machine_id: The machine, or ``None`` (sent as ``null``).
        fingerprint: The machine fingerprint, 1 to 255 bytes.
        scheme: ``fingerprint_meta.scheme``.
        source: ``fingerprint_meta.source``, or ``None`` to omit it.
        machine: The optional machine facts.
        nonce: Base64url (no padding) of 32 random bytes.
        iat: The device clock, Unix seconds.
        sdk: ``<sdk-name>/<version>``.
    """

    kind: RequestKind
    account_id: str
    product_id: str
    license_id: str | None
    machine_id: str | None
    fingerprint: str
    scheme: str
    source: str | None
    machine: MachineInfo
    nonce: str
    iat: int
    sdk: str


def request_digest(text: str) -> str:
    """Lower-case hex SHA-256 of the request text, as transmitted."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def request_file_name(kind: RequestKind, fingerprint: str) -> str:
    """The default ``.req`` name: ``tamga-<kind>-<first 8 hex of SHA-256(fingerprint)>.req``."""
    fingerprint_hash = hashlib.sha256(fingerprint.encode("utf-8", "surrogatepass")).hexdigest()
    return f"tamga-{kind.value}-{fingerprint_hash[:8]}.req"


def new_nonce() -> str:
    """A fresh nonce: 32 CSPRNG bytes as base64url without padding."""
    return base64.urlsafe_b64encode(secrets.token_bytes(NONCE_BYTES)).rstrip(b"=").decode("ascii")


def is_canonical_uuid(value: object) -> bool:
    """Whether ``value`` is a lower-case, hyphenated 8-4-4-4-12 UUID string."""
    return isinstance(value, str) and _UUID.fullmatch(value) is not None


def _is_forbidden(char: str) -> bool:
    """Control (Cc), format (Cf), line separator (Zl) and paragraph separator (Zp)."""
    code = ord(char)
    if unicodedata.category(char) in {"Cc", "Cf", "Zl", "Zp"}:
        return True
    return any(low <= code <= high for low, high in _FORMAT)


def check_text(value: object, maximum: int, what: str) -> str:
    """Free text as the server accepts it; returns the value, raises naming only ``what``."""
    if not isinstance(value, str):
        raise InvalidOfflineRequest(f"{what} must be text")
    try:
        size = len(value.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise InvalidOfflineRequest(f"{what} is not valid Unicode text") from exc
    if (
        size == 0
        or size > maximum
        or all(ord(char) in _WHITE_SPACE for char in value)
        or any(_is_forbidden(char) for char in value)
    ):
        raise InvalidOfflineRequest(f"{what} is empty, too long, blank or has control characters")
    return value


def _check_sdk(sdk: object) -> str:
    text = check_text(sdk, _MAX_SDK_BYTES, "sdk identifier")
    name, separator, version = text.partition("/")
    if not separator or not _has_visible(name) or not _has_visible(version):
        raise InvalidOfflineRequest("sdk identifier must be <name>/<version>")
    return text


def _has_visible(part: str) -> bool:
    return any(ord(char) not in _WHITE_SPACE for char in part)


def check_fingerprint(fingerprint: object) -> str:
    """A fingerprint as the server accepts it: 1 to 255 bytes of text without a NUL."""
    if not isinstance(fingerprint, str):
        raise InvalidOfflineRequest("fingerprint must be text")
    try:
        size = len(fingerprint.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise InvalidOfflineRequest("fingerprint is not valid Unicode text") from exc
    if size == 0 or size > _MAX_FINGERPRINT_BYTES or "\x00" in fingerprint:
        raise InvalidOfflineRequest("fingerprint must be 1 to 255 bytes without a NUL")
    return fingerprint


def _check_int(value: object, maximum: int, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > maximum:
        raise InvalidOfflineRequest(f"machine {what} must be a non-negative integer in range")
    return value


def _machine_members(machine: MachineInfo) -> dict[str, str | int]:
    members: dict[str, str | int] = {}
    for label, value in (
        ("name", machine.name),
        ("hostname", machine.hostname),
        ("platform", machine.platform),
    ):
        if value is not None:
            members[label] = check_text(value, _MAX_MACHINE_TEXT_BYTES, f"machine {label}")
    for label, number, maximum in (
        ("cores", machine.cores, _MAX_CORES),
        ("memory", machine.memory, _MAX_BIG),
        ("disk", machine.disk, _MAX_BIG),
    ):
        if number is not None:
            members[label] = _check_int(number, maximum, label)
    return members


def _check_nonce(nonce: object) -> str:
    if not isinstance(nonce, str) or _NONCE.fullmatch(nonce) is None:
        raise InvalidOfflineRequest("nonce must be 43 base64url characters")
    # 32 bytes leave the last character's low bits spare: only canonical text round-trips.
    raw = base64.urlsafe_b64decode(nonce + "=")
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != nonce:
        raise InvalidOfflineRequest("nonce must be canonical base64url")
    return nonce


def _check_ids(fields: RequestFields) -> None:
    for label, value in (("account_id", fields.account_id), ("product_id", fields.product_id)):
        if not is_canonical_uuid(value):
            raise InvalidOfflineRequest(f"{label} must be a lower-case hyphenated UUID")
    for label, optional in (("license_id", fields.license_id), ("machine_id", fields.machine_id)):
        if optional is not None and not is_canonical_uuid(optional):
            raise InvalidOfflineRequest(f"{label} must be a lower-case hyphenated UUID")
    if fields.kind is RequestKind.ACTIVATE:
        if fields.machine_id is not None:
            raise InvalidOfflineRequest("an activate request carries no machine_id")
    elif fields.license_id is None or fields.machine_id is None:
        raise InvalidOfflineRequest(
            f"a {fields.kind.value} request needs license_id and machine_id"
        )


def encode_request(fields: RequestFields, page_base_url: str | None) -> OfflineRequest:
    """Build and validate a request.

    Args:
        fields: The request's content.
        page_base_url: The console origin, or ``None`` for no ``url``.

    Returns:
        The request with its file name, file bytes, URL and digest.

    Raises:
        InvalidOfflineRequest: If any member would be refused by the server, or the text
            is longer than 1536 bytes. The message names the member, never its value.
    """
    if isinstance(fields.iat, bool) or not isinstance(fields.iat, int) or fields.iat < 0:
        raise InvalidOfflineRequest("iat must be a non-negative integer")
    _check_ids(fields)
    fingerprint = check_fingerprint(fields.fingerprint)
    meta: dict[str, str] = {
        "scheme": check_text(fields.scheme, _MAX_LABEL_BYTES, "fingerprint scheme")
    }
    if fields.source is not None:
        meta["source"] = check_text(fields.source, _MAX_LABEL_BYTES, "fingerprint source")
    payload = {
        "v": 1,
        "kind": fields.kind.value,
        "account_id": fields.account_id,
        "product_id": fields.product_id,
        "license_id": fields.license_id,
        "machine_id": fields.machine_id,
        "fingerprint": fingerprint,
        "fingerprint_meta": meta,
        "machine": _machine_members(fields.machine),
        "nonce": _check_nonce(fields.nonce),
        "iat": fields.iat,
        "sdk": _check_sdk(fields.sdk),
    }
    document = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    text = REQUEST_PREFIX + base64.urlsafe_b64encode(document).rstrip(b"=").decode("ascii")
    if len(text) > MAX_REQUEST_BYTES:
        raise OfflineRequestTooLarge("request is longer than 1536 bytes")
    return wrap_request(
        fields.kind, text, fields.nonce, fields.account_id, fingerprint, page_base_url
    )


def wrap_request(
    kind: RequestKind,
    text: str,
    nonce: str,
    account_id: str,
    fingerprint: str,
    page_base_url: str | None,
) -> OfflineRequest:
    """Derive the file name, file bytes, URL and digest of an already encoded request text.

    Also shows a stored pending request or receipt again.
    """
    url = (
        f"{page_base_url.rstrip('/')}/{account_id}/activate#r={text}"
        if page_base_url is not None
        else None
    )
    return OfflineRequest(
        kind=kind,
        text=text,
        file_name=request_file_name(kind, fingerprint),
        file_bytes=text.encode("ascii") + b"\n",
        url=url,
        nonce=nonce,
        digest=request_digest(text),
    )
