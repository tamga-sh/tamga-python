"""Offline (air-gapped) activation.

A device that cannot reach the Tamga API builds a request, the customer carries it to the
offline activation page on a connected machine, and brings the signed ``.tamga`` bundle
back. :class:`OfflineActivator` runs that flow and re-verifies the installed bundle at
every start against a time that cannot be moved backwards by changing the system clock.

The licence holder can forge the sealed local state, so the real bounds on abuse are the
server's ``offline_ttl`` and its seat limits, not this module.
"""

from __future__ import annotations

from tamga.offline.activator import (
    OfflineActivator,
    OfflineReceipt,
    OfflineState,
    OfflineStatus,
    VerifiedOffline,
)
from tamga.offline.bundle import BundleInfo
from tamga.offline.config import OfflineConfig, Secret
from tamga.offline.errors import (
    ClockRollback,
    InvalidOfflineRequest,
    OfflineAlreadyInstalled,
    OfflineBundleInvalid,
    OfflineBundleOutdated,
    OfflineBundleRevoked,
    OfflineConfigError,
    OfflineError,
    OfflineNonceMismatch,
    OfflineNoPendingRequest,
    OfflineReceiptLimit,
    OfflineRequestTooLarge,
    StateBackendError,
    StateMissing,
    StateTampered,
)
from tamga.offline.file_backend import FileStateBackend, default_state_dir
from tamga.offline.request import MachineInfo, OfflineRequest, RequestKind
from tamga.offline.state import MemoryStateBackend, StateBackend

__all__ = [
    "BundleInfo",
    "ClockRollback",
    "FileStateBackend",
    "InvalidOfflineRequest",
    "MachineInfo",
    "MemoryStateBackend",
    "OfflineActivator",
    "OfflineAlreadyInstalled",
    "OfflineBundleInvalid",
    "OfflineBundleOutdated",
    "OfflineBundleRevoked",
    "OfflineConfig",
    "OfflineConfigError",
    "OfflineError",
    "OfflineNoPendingRequest",
    "OfflineNonceMismatch",
    "OfflineReceipt",
    "OfflineReceiptLimit",
    "OfflineRequest",
    "OfflineRequestTooLarge",
    "OfflineState",
    "OfflineStatus",
    "RequestKind",
    "Secret",
    "StateBackend",
    "StateBackendError",
    "StateMissing",
    "StateTampered",
    "VerifiedOffline",
    "default_state_dir",
]
