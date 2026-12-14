"""A ready-made offline activation scenario for the activator tests."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from tamga.checkout.key_set import SigningKeySet
from tamga.offline import (
    MemoryStateBackend,
    OfflineActivator,
    OfflineConfig,
    OfflineRequest,
    RequestKind,
    VerifiedOffline,
)
from tamga.offline.state import Sealer, StateRecord
from tamga.testing import (
    MlDsaTestKey,
    OfflineBundleParams,
    build_offline_bundle,
    offline_bundle_from_json,
    offline_bundle_payload,
)
from tamga.testing._payloads import (
    DEFAULT_ACCOUNT_ID,
    DEFAULT_FINGERPRINT,
    DEFAULT_LICENSE_ID,
    DEFAULT_LICENSE_KEY,
    DEFAULT_PRODUCT_ID,
)

T0 = 1_800_000_000
SECRET_KEY = DEFAULT_LICENSE_KEY


class Clock:
    """A settable clock that counts how often it is read."""

    def __init__(self, now: int = T0) -> None:
        self.now = now
        self.reads = 0

    def __call__(self) -> int:
        self.reads += 1
        return self.now


class SpyBackend:
    """A memory backend that counts stores and can be made to fail."""

    def __init__(self) -> None:
        self.inner = MemoryStateBackend()
        self.stores = 0
        self.fail_store: Exception | None = None
        self.fail_load: Exception | None = None

    def load(self) -> bytes | None:
        if self.fail_load is not None:
            raise self.fail_load
        return self.inner.load()

    def store(self, data: bytes) -> None:
        if self.fail_store is not None:
            raise self.fail_store
        self.stores += 1
        self.inner.store(data)


@dataclass
class Flow:
    """One device: a key, a clock, a backend and a way to build activators for it."""

    key: MlDsaTestKey = field(default_factory=MlDsaTestKey.generate)
    clock: Clock = field(default_factory=Clock)
    backend: SpyBackend = field(default_factory=SpyBackend)
    license_id: str | None = None
    fingerprint: str = DEFAULT_FINGERPRINT
    license_key: str = SECRET_KEY
    tolerance: int = 300

    def config(self, **changes: Any) -> OfflineConfig:
        values: dict[str, Any] = {
            "account_id": DEFAULT_ACCOUNT_ID,
            "product_id": DEFAULT_PRODUCT_ID,
            "license_key": self.license_key,
            "fingerprint": self.fingerprint,
            "trusted_keys": SigningKeySet([self.key.signing_key()]),
            "license_id": self.license_id,
            "state": self.backend,
            "rollback_tolerance": self.tolerance,
            "clock": self.clock,
            "page_base_url": "https://console.example.com",
        }
        values.update(changes)
        return OfflineConfig(**values)

    def activator(self, **changes: Any) -> OfflineActivator:
        return OfflineActivator(self.config(**changes))

    def bundle_for(self, request: OfflineRequest, *, iat: int | None = None, **params: Any) -> str:
        """A bundle answering ``request``, issued at ``iat`` (default: the clock's now)."""
        built = OfflineBundleParams.answering(
            self.key, request.text, iat=self.clock.now if iat is None else iat, **params
        )
        return build_offline_bundle(self.key, built)

    def activate(self, activator: OfflineActivator, **params: Any) -> tuple[str, VerifiedOffline]:
        request = activator.create_request(RequestKind.ACTIVATE)
        bundle = self.bundle_for(request, **params)
        return bundle, activator.import_bundle(bundle)

    def sealer(self) -> Sealer:
        return Sealer(self.license_key, DEFAULT_ACCOUNT_ID, DEFAULT_PRODUCT_ID, self.fingerprint)

    def record(self) -> StateRecord:
        blob = self.backend.inner.load()
        assert blob is not None
        return self.sealer().open(blob)

    def inject(self, record: StateRecord) -> None:
        """Write ``record`` as the stored state, bypassing the activator."""
        self.backend.inner.store(self.sealer().seal(record))


def edited_bundle(flow: Flow, request: OfflineRequest, edit: Any, **params: Any) -> str:
    """A validly signed bundle whose payload ``edit`` has changed."""
    built = OfflineBundleParams.answering(flow.key, request.text, iat=flow.clock.now, **params)
    payload = offline_bundle_payload(flow.key, built)
    edit(payload)
    return offline_bundle_from_json(flow.key, json.dumps(payload))


__all__ = [
    "DEFAULT_ACCOUNT_ID",
    "DEFAULT_LICENSE_ID",
    "DEFAULT_PRODUCT_ID",
    "SECRET_KEY",
    "T0",
    "Clock",
    "Flow",
    "SpyBackend",
    "edited_bundle",
]
