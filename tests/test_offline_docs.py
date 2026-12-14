"""The README and docstrings state what the code does (checked, so they cannot drift)."""

from __future__ import annotations

from pathlib import Path

from tamga.offline import OfflineActivator

README = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")


def test_the_cost_note_counts_the_three_signatures_and_three_decryptions() -> None:
    assert "three ML-DSA-87 signatures" in README
    assert "three AES-GCM blobs" in README
    assert "three ML-DSA-87 signatures" in (OfflineActivator.__doc__ or "")
    assert "two ML-DSA-87 signatures" not in README


def _readme_block() -> str:
    start = README.index("## Offline (air-gapped) activation")
    block = README[start:]
    return block[block.index("```python") : block.index("```\n", block.index("```python") + 9)]


def test_the_readme_flow_catches_what_status_and_verify_actually_raise() -> None:
    block = _readme_block()

    assert "StateTampered" in block
    assert "OfflineBundleRevoked" in block
    assert "StateMissing" not in block


def test_the_example_catches_no_error_its_call_path_cannot_raise() -> None:
    example = (
        Path(__file__).resolve().parents[1] / "examples" / "offline_activation.py"
    ).read_text(encoding="utf-8")

    assert "except (StateTampered, OfflineBundleRevoked)" in example
    assert "StateMissing" not in example


def test_the_documented_flow_recovers_from_a_damaged_record() -> None:
    import contextlib

    from tamga.offline import (
        OfflineBundleRevoked,
        OfflineState,
        StateTampered,
    )
    from tests.offline_flow import Flow

    flow = Flow()
    flow.activate(flow.activator())
    flow.backend.inner.store(b"not a sealed record")  # damage
    activator = flow.activator()

    verified = None
    with contextlib.suppress(StateTampered, OfflineBundleRevoked):
        if activator.status().state is OfflineState.INSTALLED:
            verified = activator.verify_installed()
    assert verified is None
    _, verified = flow.activate(activator)

    assert activator.verify_installed().bundle.jti == verified.bundle.jti


def test_every_offline_error_is_a_value_error_and_the_two_that_surprise_say_so() -> None:
    from tamga.offline import OfflineConfigError, StateBackendError

    assert issubclass(StateBackendError, ValueError)
    assert issubclass(OfflineConfigError, ValueError)
    assert "ValueError" in (StateBackendError.__doc__ or "")
    assert "ValueError" in (OfflineConfigError.__doc__ or "")


def test_the_readme_documents_the_follow_up_recovery_paths() -> None:
    from tamga.offline.file_backend import STATE_FILE_NAME

    assert STATE_FILE_NAME in README  # A43
    assert "OFFLINE_REPLAY_EXPIRED" in README  # A42
    assert "discard_pending()" in README
    assert "FILE_NOT_YET_VALID" in README  # A44
    assert "correct the device clock" in README.lower()
    assert "TRANSFER_LIMIT_EXCEEDED" in README  # A39
    assert "clear_deactivation_receipt(jti)" in README  # A45
    assert "OFFLINE_REQUEST_TOO_LARGE" in README  # A47
