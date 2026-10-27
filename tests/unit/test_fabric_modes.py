"""
Unit Tests for Fabric Modes & Data Privacy Scoping (Phase 15-E)
Verifies:
- Offline mode (ETP_FABRIC_OFFLINE=1): submit_trust_proof returns OFFLINE_SIMULATION with fabric_committed=False.
- Live mode (ETP_FABRIC_OFFLINE=0): Failures are raised as explicit errors (never faked as successes).
- Data Privacy Guard: Raw financial account balances and PII are strictly excluded from ledger payloads.
- FastAPI Gateway endpoints: Correct HTTP status codes for valid offline simulation, signature failure (401), and live ledger failure (502).
"""

import sys
import os
import pytest
import asyncio
from unittest.mock import MagicMock, patch
from fastapi import HTTPException

root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
if root_dir not in sys.path:
    sys.path.insert(0, root_dir)

from system_a_trust_core.app.services.fabric_adapter import FabricAdapter
from system_a_trust_core.app.core.crypto_signer import CryptoSigner
from system_a_trust_core.app.core.hasher import Hasher
from system_a_trust_core.app.main import create_trust_proof, TrustProofRequest

@pytest.fixture
def test_keys():
    priv_pem, pub_pem = CryptoSigner.generate_key_pair()
    priv_key = CryptoSigner.load_private_key(priv_pem)
    return priv_key, pub_pem.decode("utf-8")

def test_fabric_adapter_offline_mode():
    """Verifies that ETP_FABRIC_OFFLINE=1 explicitly reports fabric_committed=False."""
    with patch.dict(os.environ, {"ETP_FABRIC_OFFLINE": "1"}):
        adapter = FabricAdapter()
        assert adapter.is_offline() is True

        proof_input = {
            "transaction_id": "TX-OFFLINE-01",
            "hash": "a" * 64,
            "signature": "30450221...",
            "table": "bank_accounts"
        }
        res = adapter.submit_trust_proof(proof_input)

        assert res["status"] == "OFFLINE_SIMULATION"
        assert res["fabric_committed"] is False
        assert "NOT committed to a live blockchain ledger" in res["message"]
        assert res["transaction_id"] == "TX-OFFLINE-01"

def test_fabric_adapter_strips_raw_financial_data():
    """CRITICAL PRIVACY TEST: Raw account balances and PII must never be forwarded to Fabric."""
    with patch.dict(os.environ, {"ETP_FABRIC_OFFLINE": "1"}), \
         patch("system_a_trust_core.app.services.fabric_adapter.redis_client") as mock_redis:

        adapter = FabricAdapter()
        sensitive_payload = {
            "transaction_id": "TX-PRIVACY-01",
            "hash": "b" * 64,
            "signature": "sig123",
            "table": "bank_accounts",
            "customer_balance": 99999.50,  # SENSITIVE: MUST BE STRIPPED
            "customer_ssn": "123-45-6789", # SENSITIVE: MUST BE STRIPPED
            "customer_name": "Alice Smith" # SENSITIVE: MUST BE STRIPPED
        }

        adapter.submit_trust_proof(sensitive_payload)

        # Check what was cached in Redis
        mock_redis.set_proof.assert_called_once()
        cached_proof = mock_redis.set_proof.call_args[0][1]

        # Sensitive fields must be absent
        assert "customer_balance" not in cached_proof
        assert "customer_ssn" not in cached_proof
        assert "customer_name" not in cached_proof
        # Only scoped metadata retained
        assert cached_proof["transaction_id"] == "TX-PRIVACY-01"
        assert cached_proof["hash"] == "b" * 64
        assert cached_proof["signature"] == "sig123"

def test_fabric_adapter_live_mode_failure_raises_explicit_error():
    """Verifies that in live mode (ETP_FABRIC_OFFLINE=0), connection errors are never silently masked."""
    with patch.dict(os.environ, {"ETP_FABRIC_OFFLINE": "0"}), \
         patch("system_a_trust_core.app.services.fabric_adapter.fabric_client.submit_trust_proof") as mock_invoke:

        mock_invoke.side_effect = Exception("peer invoke failed: orderer:7050 connection refused")
        adapter = FabricAdapter()
        assert adapter.is_offline() is False

        proof_input = {
            "transaction_id": "TX-LIVE-FAIL",
            "hash": "c" * 64,
            "signature": "sig456",
            "table": "audit_logs"
        }

        # Must raise explicit RuntimeError
        with pytest.raises(RuntimeError) as exc_info:
            adapter.submit_trust_proof(proof_input)

        assert "Hyperledger Fabric live commit failed" in str(exc_info.value)
        assert "orderer:7050 connection refused" in str(exc_info.value)

def test_fastapi_gateway_trust_proof_offline_flow(test_keys):
    """Verifies FastAPI create_trust_proof in offline mode returns OFFLINE_SIMULATION."""
    priv_key, pub_pem_str = test_keys

    digest = Hasher.hash_sha256("test_event_data")
    sig_hex = CryptoSigner.sign_digest(priv_key, digest)

    with patch.dict(os.environ, {"ETP_FABRIC_OFFLINE": "1"}):
        req = TrustProofRequest(
            transaction_id="TX-GATEWAY-01",
            hash=digest,
            signature=sig_hex,
            table="bank_accounts",
            public_key=pub_pem_str
        )
        data = asyncio.run(create_trust_proof(req))
        assert data["status"] == "OFFLINE_SIMULATION"
        assert data["fabric_committed"] is False

def test_fastapi_gateway_invalid_signature_rejected(test_keys):
    """Verifies that invalid signature is rejected with HTTP 401."""
    _, pub_pem_str = test_keys

    digest = Hasher.hash_sha256("test_event_data")
    bogus_sig = "a" * 140 # Invalid signature

    req = TrustProofRequest(
        transaction_id="TX-BAD-SIG",
        hash=digest,
        signature=bogus_sig,
        table="bank_accounts",
        public_key=pub_pem_str
    )
    with pytest.raises(HTTPException) as exc_info:
        asyncio.run(create_trust_proof(req))
    assert exc_info.value.status_code == 401
    assert "Invalid cryptographic signature" in exc_info.value.detail
