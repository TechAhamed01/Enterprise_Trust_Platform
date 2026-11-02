"""
Phase 19: Live Hyperledger Fabric Ledger Integration & Channel Telemetry Tests
Validates:
1. Live / Mocked Channel Ingestion Test:
   - Submit a cryptographically valid proof with ETP_FABRIC_OFFLINE=0.
   - Assert fabric_committed == True, block_number >= 1, and tx_id is present.
2. Ledger Query & State Verification Test:
   - Retrieve committed proof via fabric_client.get_trust_proof(tx_id) and verify exact payload digest match.
3. Graceful Fallback on Fabric Disconnect Test:
   - Simulate a network timeout or peer disconnect.
   - Assert the API does NOT crash, returns HTTP 200/201, caches proof in Redis, and sets fabric_committed == False.
4. Idempotent Duplicate Prevention on Ledger:
   - Assert re-submitting an existing Fabric transaction is flagged or handled idempotently.
5. Telemetry & Channel Status Verification:
   - Assert GET /api/v1/trust/ledger/status exposes live channel ID ('etp-channel'), block height, and mode.
"""

import os
import sys
import uuid
import pytest
import asyncio
from unittest.mock import patch
from fastapi.testclient import TestClient

root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
if root_dir not in sys.path:
    sys.path.insert(0, root_dir)

from system_a_trust_core.app.main import app, create_trust_proof, TrustProofRequest
from system_a_trust_core.app.core.crypto_signer import CryptoSigner
from system_a_trust_core.app.core.hasher import Hasher
from system_a_trust_core.app.core.fabric_client import fabric_client
from system_a_trust_core.app.core.fabric_harness import fabric_harness
from system_a_trust_core.app.services.redis_adapter import redis_client


@pytest.fixture
def test_keys():
    """Generates an ephemeral ECDSA P-256 keypair for proof signing."""
    priv_pem, pub_pem = CryptoSigner.generate_key_pair()
    priv_key = CryptoSigner.load_private_key(priv_pem)
    return priv_key, pub_pem.decode("utf-8")


@pytest.fixture(autouse=True)
def reset_ledger_state():
    """Ensures a clean harness state before and after each test."""
    fabric_harness.reset()
    if redis_client:
        redis_client._memory_cache.clear()
    yield
    fabric_harness.reset()
    if redis_client:
        redis_client._memory_cache.clear()


class TestFabricLedgerIntegrationPhase19:

    def test_live_fabric_channel_ingestion(self, test_keys):
        """
        Requirement D.1: Live / Mocked Channel Ingestion Test
        Submits a cryptographically valid proof with ETP_FABRIC_OFFLINE=0.
        Asserts fabric_committed == True, block_number >= 1, tx_id present, and channel == 'etp-channel'.
        """
        priv_key, pub_pem = test_keys
        uid = uuid.uuid4().hex[:8]
        tx_id = f"TX-FABRIC-LIVE-{uid}"
        payload_hash = Hasher.hash_sha256(f"account_balance_transfer:5000.00:{uid}")
        signature = CryptoSigner.sign_digest(priv_key, payload_hash)

        req = TrustProofRequest(
            transaction_id=tx_id,
            hash=payload_hash,
            signature=signature,
            table="bank_accounts",
            public_key=pub_pem
        )

        with patch.dict(os.environ, {"ETP_FABRIC_OFFLINE": "0", "ETP_FABRIC_USE_HARNESS": "1"}):
            res = asyncio.run(create_trust_proof(req))

            assert res["status"] == "COMMITTED"
            assert res["fabric_committed"] is True
            assert isinstance(res["block_number"], int)
            assert res["block_number"] >= 1
            assert res["channel_id"] == "etp-channel"
            assert "tx_id" in res and res["tx_id"] is not None
            assert len(res["tx_id"]) > 0
            assert res["transaction_id"] == tx_id
            assert res["hash"] == payload_hash

    def test_ledger_query_and_state_verification(self, test_keys):
        """
        Requirement D.2: Ledger Query & State Verification Test
        Retrieves committed proof via fabric_client.get_trust_proof(tx_id)
        and verifies exact payload digest match.
        """
        priv_key, pub_pem = test_keys
        uid = uuid.uuid4().hex[:8]
        tx_id = f"TX-FABRIC-QUERY-{uid}"
        payload_hash = Hasher.hash_sha256(f"wallet_topup:1000.00:{uid}")
        signature = CryptoSigner.sign_digest(priv_key, payload_hash)

        req = TrustProofRequest(
            transaction_id=tx_id,
            hash=payload_hash,
            signature=signature,
            table="wallets",
            public_key=pub_pem
        )

        with patch.dict(os.environ, {"ETP_FABRIC_OFFLINE": "0", "ETP_FABRIC_USE_HARNESS": "1"}):
            # 1. Ingest
            ingest_res = asyncio.run(create_trust_proof(req))
            assert ingest_res["fabric_committed"] is True

            # 2. Query world state directly from Fabric
            ledger_proof = fabric_client.get_trust_proof(tx_id)
            assert ledger_proof is not None
            assert ledger_proof["transaction_id"] == tx_id
            assert ledger_proof["hash"] == payload_hash
            assert ledger_proof["signature"] == signature
            assert ledger_proof["table"] == "wallets"

            # 3. Query via REST Gateway
            client = TestClient(app)
            get_res = client.get(f"/api/v1/trust/proof/{tx_id}")
            assert get_res.status_code == 200
            data = get_res.json()
            assert data["proof"]["hash"] == payload_hash
            assert data["proof"]["transaction_id"] == tx_id

    def test_graceful_fallback_on_fabric_disconnect(self, test_keys):
        """
        Requirement D.3: Graceful Fallback on Fabric Disconnect Test
        Simulates peer disconnect / network timeout.
        Asserts the API does NOT crash, returns HTTP 201, caches proof in Redis,
        and sets fabric_committed == False.
        """
        priv_key, pub_pem = test_keys
        uid = uuid.uuid4().hex[:8]
        tx_id = f"TX-FABRIC-DISC-{uid}"
        payload_hash = Hasher.hash_sha256(f"emergency_transaction:400.00:{uid}")
        signature = CryptoSigner.sign_digest(priv_key, payload_hash)

        req = TrustProofRequest(
            transaction_id=tx_id,
            hash=payload_hash,
            signature=signature,
            table="bank_accounts",
            public_key=pub_pem
        )

        with patch.dict(os.environ, {"ETP_FABRIC_OFFLINE": "0", "ETP_FABRIC_USE_HARNESS": "1"}):
            # Simulate peer disconnect
            fabric_harness.set_disconnect("peer invoke failed: orderer:7050 connection refused")

            try:
                # Submitting must NOT crash or return 500/502
                res = asyncio.run(create_trust_proof(req))

                assert res["fabric_committed"] is False
                assert res["status"] == "FALLBACK_CACHED"
                assert res["block_number"] is None
                assert "orderer:7050 connection refused" in res.get("fallback_reason", "")

                # Assert fallback cached in Redis
                if redis_client:
                    cached = redis_client.get_proof(tx_id)
                    assert cached is not None
                    assert cached["hash"] == payload_hash
            finally:
                fabric_harness.reconnect()

    def test_idempotent_duplicate_prevention_on_ledger(self, test_keys):
        """
        Requirement D.4: Idempotent Duplicate Prevention on Ledger
        Asserts re-submitting an existing Fabric transaction is flagged or handled idempotently
        without corrupting block state or incrementing block height falsely.
        """
        priv_key, _ = test_keys
        uid = uuid.uuid4().hex[:8]
        tx_id = f"TX-FABRIC-IDEM-{uid}"
        payload_hash = Hasher.hash_sha256(f"loan_settlement:2500.00:{uid}")
        signature = CryptoSigner.sign_digest(priv_key, payload_hash)

        proof_data = {
            "transaction_id": tx_id,
            "hash": payload_hash,
            "signature": signature,
            "table": "loans"
        }

        with patch.dict(os.environ, {"ETP_FABRIC_OFFLINE": "0", "ETP_FABRIC_USE_HARNESS": "1"}):
            # 1. Initial Submission
            first_commit = fabric_client.put_trust_proof(proof_data)
            assert first_commit["fabric_committed"] is True
            initial_block = first_commit["block_number"]
            initial_tx_id = first_commit["tx_id"]

            # 2. Duplicate Submission with identical data
            second_commit = fabric_client.put_trust_proof(proof_data)
            assert second_commit["fabric_committed"] is True
            assert second_commit.get("idempotent") is True
            assert second_commit["block_number"] == initial_block
            assert second_commit["tx_id"] == initial_tx_id

    def test_ledger_telemetry_status_endpoint(self):
        """
        Requirement C & D.5: Telemetry Status Endpoint Test
        Asserts GET /api/v1/trust/ledger/status reflects live channel ID, block height,
        and switches dynamically between LIVE and OFFLINE_SIMULATION.
        """
        client = TestClient(app)

        # 1. Live Mode Status
        with patch.dict(os.environ, {"ETP_FABRIC_OFFLINE": "0", "ETP_FABRIC_USE_HARNESS": "1"}):
            res_live = client.get("/api/v1/trust/ledger/status")
            assert res_live.status_code == 200
            data_live = res_live.json()
            assert data_live["status"] == "ONLINE"
            assert data_live["mode"] == "LIVE"
            assert data_live["channel_id"] == "etp-channel"
            assert data_live["block_height"] >= 1
            assert data_live["chaincode"] == "trustproof"

        # 2. Offline Mode Status
        with patch.dict(os.environ, {"ETP_FABRIC_OFFLINE": "1"}):
            res_offline = client.get("/api/v1/trust/ledger/status")
            assert res_offline.status_code == 200
            data_offline = res_offline.json()
            assert data_offline["status"] == "OFFLINE_SIMULATION"
            assert data_offline["mode"] == "OFFLINE_SIMULATION"
            assert data_offline["channel_id"] == "etp-channel"
            assert data_offline["block_height"] == 0

    def test_non_existent_proof_query_raises_clean_error(self):
        """
        Verifies that querying a non-existent transaction raises a clean KeyError / 404
        matching the Go smart contract error contract ('the proof %s does not exist').
        """
        with patch.dict(os.environ, {"ETP_FABRIC_OFFLINE": "0", "ETP_FABRIC_USE_HARNESS": "1"}):
            uid = uuid.uuid4().hex[:12]
            non_existent_tx = f"TX-NON-EXISTENT-{uid}"
            with pytest.raises(KeyError) as exc_info:
                fabric_client.get_trust_proof(non_existent_tx)
            assert f"the proof {non_existent_tx} does not exist" in str(exc_info.value)

            client = TestClient(app)
            res = client.get(f"/api/v1/trust/proof/{non_existent_tx}")
            assert res.status_code == 404

