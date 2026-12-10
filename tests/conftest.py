"""Shared pytest fixtures: a mock-transport HTTP client and throwaway keypairs.

These fixtures are test infrastructure, not SDK business logic — they exist
so endpoint tests can drive a ``TamgaClient`` without touching the network,
and so the crypto tests have deterministic, disposable keypairs to
sign/verify against.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import httpx
import pytest

from tamga.client import TamgaClient, TamgaConfig
from tests.ml_dsa_support import MlDsaPrivate, MlDsaPublic, generate_ml_dsa


@pytest.fixture
def mock_transport_handler() -> Callable[[httpx.Request], httpx.Response]:
    """Default handler for the mock transport: an unconditional 501.

    Every endpoint test supplies its own handler through the ``make_client``
    factory below. This default exists so a test that forgets to fails
    loudly instead of reaching the network.
    """

    def _handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(501, json={"errors": [{"code": "NOT_IMPLEMENTED"}]})

    return _handler


@pytest.fixture
def mock_http_client(
    mock_transport_handler: Callable[[httpx.Request], httpx.Response],
) -> httpx.Client:
    """An ``httpx.Client`` backed by ``httpx.MockTransport`` — no real network I/O."""
    return httpx.Client(transport=httpx.MockTransport(mock_transport_handler))


@pytest.fixture
def ml_dsa_keypair() -> tuple[MlDsaPrivate, MlDsaPublic]:
    """A throwaway ML-DSA-87 keypair; signatures are 4627 bytes, the key is SPKI DER."""
    return generate_ml_dsa()


@pytest.fixture
def sample_license_key() -> str:
    """A fixed license key string used across the HKDF known-answer tests."""
    return "TEST-LICENSE-KEY-0000-1111-2222-3333"


@pytest.fixture
def sample_fingerprint() -> str:
    """A fixed machine fingerprint used across HKDF known-answer tests."""
    return "test-machine-fingerprint-abc123"


@pytest.fixture
def sample_account_id() -> str:
    """A fixed account UUID string used across client-config and proof-payload tests."""
    return "018f2f3a-0000-7000-8000-000000000001"


@pytest.fixture
def make_client() -> Callable[[Callable[[httpx.Request], httpx.Response]], TamgaClient]:
    """Factory fixture: build a ``TamgaClient`` wired to a caller-supplied mock handler.

    Used by every endpoint-method test to exercise real request-building and
    response-parsing logic without any network I/O.
    """

    def _make(handler: Callable[[httpx.Request], httpx.Response]) -> TamgaClient:
        config = TamgaConfig(account_id="018f2f3a-0000-7000-8000-000000000001", host="api.tamga.sh")
        return TamgaClient(config, transport=httpx.MockTransport(handler))

    return _make


@pytest.fixture
def json_api_error_body() -> dict[str, Any]:
    """A canned JSON:API error envelope for ``tamga.errors`` parsing tests."""
    return {
        "errors": [
            {
                "id": "018f2f3a-0000-7000-8000-000000000099",
                "status": "404",
                "code": "NOT_FOUND",
                "title": "Not Found",
                "detail": "The requested resource does not exist.",
                "source": {"pointer": None},
            }
        ]
    }
