"""Configuration of an :class:`~tamga.offline.OfflineActivator`."""

from __future__ import annotations

import hmac
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import NoReturn
from uuid import UUID

from tamga.checkout.key_set import SigningKeySet
from tamga.checkout.options import LicenseVerifyOptions
from tamga.fingerprint.hardware.metadata import activation_metadata
from tamga.fingerprint.hardware.model import HardwareFingerprint
from tamga.offline.errors import InvalidOfflineRequest, OfflineConfigError
from tamga.offline.request import check_fingerprint, check_text, is_canonical_uuid
from tamga.offline.state import StateBackend

DEFAULT_ROLLBACK_TOLERANCE = 300
"""How far behind its highest seen time the system clock may be, in seconds."""
MIN_ROLLBACK_TOLERANCE = 60
"""Below a minute, ordinary clock adjustments would lock a device out."""
MAX_ROLLBACK_TOLERANCE = 3600


class Secret:
    """Holds a secret so that no ``repr``, ``str``, format or pickle can show it."""

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        """Wrap ``value``."""
        self._value = value

    def reveal(self) -> str:
        """The secret itself. Call it only where it is used."""
        return self._value

    def __eq__(self, other: object) -> bool:
        """Equal to another ``Secret`` with the same value, compared in constant time."""
        if not isinstance(other, Secret):
            return NotImplemented
        return hmac.compare_digest(
            self._value.encode("utf-8", "surrogatepass"),
            other._value.encode("utf-8", "surrogatepass"),
        )

    def __hash__(self) -> int:
        """A hash that is stable within the process and reveals nothing printable."""
        return hash(self._value)

    def __repr__(self) -> str:
        """Never the value."""
        return "Secret(<redacted>)"

    __str__ = __repr__

    def __format__(self, _spec: str) -> str:
        """Never the value."""
        return "<redacted>"

    def __reduce__(self) -> NoReturn:
        """A secret is never serialised."""
        raise TypeError("a Secret cannot be pickled")


def _system_clock() -> int:
    return int(time.time())


@dataclass(frozen=True)
class OfflineConfig:
    """Everything an :class:`~tamga.offline.OfflineActivator` needs.

    The licence key is never shown by ``repr`` or ``str`` and never written anywhere: it
    opens the encrypted files of a bundle and seals the local state.

    Attributes:
        account_id: The account this application belongs to, a lower-case canonical UUID.
        product_id: The product, a lower-case canonical UUID.
        license_key: The customer's licence key, as text or a :class:`Secret`. Text is wrapped
            in a :class:`Secret` as the config is built, so ``repr``, ``pickle`` and
            ``dataclasses.asdict`` can never show (or copy) it.
        fingerprint: This machine's fingerprint: a detected
            :class:`~tamga.fingerprint.HardwareFingerprint` (its provenance goes into the
            request) or a plain string (scheme ``custom``). The same value the application
            would send on online activation.
        trusted_keys: The account's signing key set **compiled into the build**
            (:meth:`SigningKeySet.from_public_keys`). Never fill it from a fetched key set.
        license_id: Optional. Set it when the application knows the licence's id and a
            bundle for another licence is refused.
        state: Where the sealed record lives. ``None`` means a
            :class:`~tamga.offline.FileStateBackend` in :func:`~tamga.offline.default_state_dir`,
            which does not exist on iOS and Android: pass a backend there.
        page_base_url: The console origin (``https://console.example.com``). When set, a
            request also carries the URL of the offline activation page.
        rollback_tolerance: How far the system clock may fall behind the highest time
            already seen before ``CLOCK_ROLLBACK``, in seconds (60 to 3600).
        clock: Returns the system time in Unix seconds. The one clock of the activator; it
            also drives file expiry checks.
        verify_options: Extra rules for the licence (policies, entitlements). The product is
            always the configured one and the files must always be encrypted.
    """

    account_id: UUID | str
    product_id: UUID | str
    license_key: str | Secret = field(repr=False)
    fingerprint: str | HardwareFingerprint = field(repr=False)
    trusted_keys: SigningKeySet
    license_id: UUID | str | None = None
    state: StateBackend | None = None
    page_base_url: str | None = None
    rollback_tolerance: int = DEFAULT_ROLLBACK_TOLERANCE
    clock: Callable[[], int] = _system_clock
    verify_options: LicenseVerifyOptions | None = None

    def __post_init__(self) -> None:
        """Wrap a text licence key in a :class:`Secret`."""
        if isinstance(self.license_key, str) and self.license_key:
            object.__setattr__(self, "license_key", Secret(self.license_key))


@dataclass(frozen=True)
class ResolvedConfig:
    """A validated configuration, with the licence key held in a :class:`Secret`."""

    account_id: str
    product_id: str
    license_id: str | None
    license_key: Secret
    fingerprint: str
    scheme: str
    source: str | None
    trusted_keys: SigningKeySet
    state: StateBackend | None
    page_base_url: str | None
    tolerance: int
    clock: Callable[[], int]
    verify_options: LicenseVerifyOptions

    def __repr__(self) -> str:
        """Ids and the page only; no key, no fingerprint."""
        return (
            f"ResolvedConfig(account_id={self.account_id!r}, product_id={self.product_id!r}, "
            f"license_id={self.license_id!r})"
        )


def _uuid_text(value: object, what: str) -> str:
    text = str(value) if isinstance(value, UUID) else value
    if not isinstance(text, str) or not is_canonical_uuid(text):
        raise OfflineConfigError(f"{what} must be a lower-case canonical UUID")
    return text


def normalize_page_base_url(url: str) -> str:
    """The console origin without a trailing slash.

    Raises:
        OfflineConfigError: If it is not an http(s) URL, or has a query, a fragment or
            whitespace.
    """
    if not isinstance(url, str):
        raise OfflineConfigError("page_base_url must be text")
    lowered = url.lower()
    has_host = (
        lowered.startswith(("http://", "https://")) and len(url.split("://", 1)[1].strip("/")) > 0
    )
    if not has_host or any(char.isspace() for char in url) or "?" in url or "#" in url:
        raise OfflineConfigError(
            "page_base_url must be an http(s) URL without a query, fragment or whitespace"
        )
    return url.rstrip("/")


def resolve_config(config: OfflineConfig) -> ResolvedConfig:
    """Validate ``config``; the returned copy never holds the licence key in the clear.

    Raises:
        OfflineConfigError: For every unusable member. The message names the member, never a
            value.
    """
    tolerance = config.rollback_tolerance
    if (
        isinstance(tolerance, bool)
        or not isinstance(tolerance, int)
        or not MIN_ROLLBACK_TOLERANCE <= tolerance <= MAX_ROLLBACK_TOLERANCE
    ):
        raise OfflineConfigError(
            f"rollback_tolerance must be {MIN_ROLLBACK_TOLERANCE} to "
            f"{MAX_ROLLBACK_TOLERANCE} seconds"
        )
    account_id = _uuid_text(config.account_id, "account_id")
    product_id = _uuid_text(config.product_id, "product_id")
    license_id = None if config.license_id is None else _uuid_text(config.license_id, "license_id")
    license_key = config.license_key
    key_text = license_key.reveal() if isinstance(license_key, Secret) else license_key
    if not isinstance(key_text, str) or not key_text:
        raise OfflineConfigError("license_key is required")
    if not isinstance(config.trusted_keys, SigningKeySet) or len(config.trusted_keys) == 0:
        raise OfflineConfigError("trusted_keys must hold at least one ML-DSA-87 key")
    value, scheme, source = _fingerprint_parts(config.fingerprint)
    page = None if config.page_base_url is None else normalize_page_base_url(config.page_base_url)
    if not callable(config.clock):
        raise OfflineConfigError("clock must be a callable returning Unix seconds")
    return ResolvedConfig(
        account_id=account_id,
        product_id=product_id,
        license_id=license_id,
        license_key=Secret(key_text),
        fingerprint=value,
        scheme=scheme,
        source=source,
        trusted_keys=config.trusted_keys,
        state=config.state,
        page_base_url=page,
        tolerance=tolerance,
        clock=config.clock,
        verify_options=_options(config.verify_options, product_id),
    )


def _fingerprint_parts(fingerprint: str | HardwareFingerprint) -> tuple[str, str, str | None]:
    value = fingerprint.value if isinstance(fingerprint, HardwareFingerprint) else fingerprint
    meta = activation_metadata(fingerprint)["fingerprint"]
    scheme, source = meta.get("scheme"), meta.get("source")
    try:
        check_fingerprint(value)
        check_text(scheme, 64, "fingerprint scheme")
        if source is not None:
            check_text(source, 64, "fingerprint source")
    except InvalidOfflineRequest as exc:
        raise OfflineConfigError(f"the fingerprint is unusable: {exc}") from exc
    return value, scheme, source


def _options(given: LicenseVerifyOptions | None, product_id: str) -> LicenseVerifyOptions:
    base = given if given is not None else LicenseVerifyOptions()
    if base.expected_product_id is not None and str(base.expected_product_id).lower() != product_id:
        raise OfflineConfigError("verify_options names a different product than product_id")
    return LicenseVerifyOptions(
        expected_product_id=product_id,
        expected_policy_ids=base.expected_policy_ids,
        require_encrypted=True,
        require_expiry=base.require_expiry,
        enforce_license_state=base.enforce_license_state,
        required_entitlements=base.required_entitlements,
    )
