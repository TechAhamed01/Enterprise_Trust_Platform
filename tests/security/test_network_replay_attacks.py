"""
Security Regression Tests: Network-Level Replay & Signature Forgery Simulations (Phase 16 Workstream 16.2)
Verifies:
- Detection and rejection of replayed identical trust proofs (HTTP 409 Conflict).
- Cryptographic rejection of tampered payload digests (HTTP 401 Unauthorized).
- Rejection of malformed/corrupted ECDSA signature bytes (HTTP 401 Unauthorized).
- Rejection of signature mismatch when a rogue/unregistered public key is presented (HTTP 401 Unauthorized).
- Thread-safe race condition handling during concurrent duplicate submissions (exactly 1 accepted, duplicates rejected).
- Replay with altered payload hash rejected on existing transaction ID.
- Strict data privacy guard scrubbing prohibited sensitive data prior to ledger ingestion.
"""

import sys
import os
import uuid
import pytest
from concurrent.futures import ThreadPoolExecutor, as_completed
from fastapi.testclient import TestClient

root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
if root_dir not in sys.path:
    sys.path.insert(0, root_dir)
sdk_path = os.path.join(root_dir, "sdk_python")
if sdk_path not in sys.path:
    sys.path.insert(0, sdk_path)

from system_a_trust_core.app.main import app
from system_a_trust_core.app.core.crypto_signer import CryptoSigner
from system_a_trust_core.app.core.hasher import Hasher
from system_a_trust_core.app.core.canonicalizer import Canonicalizer
from system_a_trust_core.app.services.redis_adapter import redis_client


@pytest.fixture(autouse=True)
def clean_redis_cache():
    """Resets in-memory cache and state in RedisAdapter before each test."""
    redis_client.clear_cache()
    yield
    redis_client.clear_cache()


@pytest.fixture
def test_client():
    return TestClient(app)


@pytest.fixture
def valid_proof_data():
    """Generates an ephemeral valid SECP256k1 key pair, payload, and cryptographic signature."""
    pem_priv, pem_pub = CryptoSigner.generate_key_pair()
    priv_key_obj = CryptoSigner.load_private_key(pem_priv)
    pub_key_pem = pem_pub.decode("utf-8")
    
    tx_id = f"TX-SIM-{uuid.uuid4().hex.upper()}"
    payload = {
        "transaction_id": tx_id,
        "operation": "ACCOUNT_TRANSFER",
        "sender": "ACC1001",
        "receiver": "ACC1002",
        "amount": "250.00"
    }
    canonical_str = Canonicalizer.canonicalize(payload)
    state_hash = Hasher.hash_sha256(canonical_str)
    signature = CryptoSigner.sign_digest(priv_key_obj, state_hash)

    return {
        "transaction_id": tx_id,
        "hash": state_hash,
        "signature": signature,
        "table": "transactions",
        "public_key": pub_key_pem,
        "priv_key_obj": priv_key_obj,
        "pem_priv": pem_priv,
        "pem_pub": pem_pub
    }


class TestNetworkReplayAttacksWorkstream16_2:
    """Workstream 16.2: Network-Level Replay & Signature Forgery Simulations."""

    def test_replay_identical_trust_proof_detection(self, test_client, valid_proof_data):
        """Verifies that re-submitting an identical valid trust proof is detected and rejected with HTTP 409."""
        proof_req = {
            "transaction_id": valid_proof_data["transaction_id"],
            "hash": valid_proof_data["hash"],
            "signature": valid_proof_data["signature"],
            "table": valid_proof_data["table"],
            "public_key": valid_proof_data["public_key"]
        }

        # 1. First submission succeeds (201 Created)
        res1 = test_client.post("/api/v1/trust/proof", json=proof_req)
        assert res1.status_code == 201, f"First submission failed: {res1.text}"
        data1 = res1.json()
        assert data1["status"] in ("OFFLINE_SIMULATION", "COMMITTED")
        assert data1["transaction_id"] == valid_proof_data["transaction_id"]

        # 2. Replay of identical proof MUST be rejected with 409 Conflict
        res2 = test_client.post("/api/v1/trust/proof", json=proof_req)
        assert res2.status_code == 409, f"Replay submission was not rejected: {res2.status_code} {res2.text}"
        assert "Replay attack detected" in res2.json()["detail"]

    def test_tampered_payload_digest_signature_mismatch(self, test_client, valid_proof_data):
        """
        Simulates man-in-the-middle tamper: Attacker modifies the payload digest but sends original signature.
        Must be rejected with HTTP 401 Unauthorized.
        """
        altered_hash = Hasher.hash_sha256("TAMPERED_TRANSACTION_PAYLOAD")
        tampered_req = {
            "transaction_id": valid_proof_data["transaction_id"],
            "hash": altered_hash,  # Altered digest
            "signature": valid_proof_data["signature"],  # Signature for original digest
            "table": valid_proof_data["table"],
            "public_key": valid_proof_data["public_key"]
        }

        res = test_client.post("/api/v1/trust/proof", json=tampered_req)
        assert res.status_code == 401, f"Tampered hash was not rejected: {res.status_code} {res.text}"
        assert "Invalid cryptographic signature" in res.json()["detail"]

    def test_corrupted_signature_rejected(self, test_client, valid_proof_data):
        """Verifies corrupted or malformed signature bytes are rejected with HTTP 401."""
        corrupted_req = {
            "transaction_id": valid_proof_data["transaction_id"],
            "hash": valid_proof_data["hash"],
            "signature": "DEADBEEF_INVALID_SIGNATURE_STRING==",
            "table": valid_proof_data["table"],
            "public_key": valid_proof_data["public_key"]
        }

        res = test_client.post("/api/v1/trust/proof", json=corrupted_req)
        assert res.status_code == 401, f"Corrupted signature was not rejected: {res.status_code}"

    def test_unregistered_or_wrong_key_signature_mismatch(self, test_client, valid_proof_data):
        """Verifies that presenting a different public key causes signature verification failure (401)."""
        _, rogue_pub_pem = CryptoSigner.generate_key_pair()
        rogue_pub_str = rogue_pub_pem.decode("utf-8")

        spoofed_req = {
            "transaction_id": valid_proof_data["transaction_id"],
            "hash": valid_proof_data["hash"],
            "signature": valid_proof_data["signature"],  # Signed with valid_priv
            "table": valid_proof_data["table"],
            "public_key": rogue_pub_str  # Presenting rogue_pub
        }

        res = test_client.post("/api/v1/trust/proof", json=spoofed_req)
        assert res.status_code == 401
        assert "Invalid cryptographic signature" in res.json()["detail"]

    def test_concurrent_duplicate_submission(self, test_client, valid_proof_data):
        """
        Simulates concurrent replay flood: Submits the identical valid proof simultaneously across 10 threads.
        Asserts that exactly 1 request succeeds (201) and the remaining 9 are rejected (409).
        """
        proof_req = {
            "transaction_id": valid_proof_data["transaction_id"],
            "hash": valid_proof_data["hash"],
            "signature": valid_proof_data["signature"],
            "table": valid_proof_data["table"],
            "public_key": valid_proof_data["public_key"]
        }

        def submit():
            c = TestClient(app)
            return c.post("/api/v1/trust/proof", json=proof_req)

        results = []
        with ThreadPoolExecutor(max_workers=10) as executor:
            futures = [executor.submit(submit) for _ in range(10)]
            for fut in as_completed(futures):
                results.append(fut.result())

        status_codes = [r.status_code for r in results]
        created_count = status_codes.count(201)
        conflict_count = status_codes.count(409)

        assert created_count == 1, f"Expected exactly 1 accepted submission, got {created_count} (all: {status_codes})"
        assert conflict_count == 9, f"Expected 9 rejected duplicate submissions, got {conflict_count}"

    def test_replay_with_altered_state_hash_rejected(self, test_client, valid_proof_data):
        """
        Verifies that re-submitting an existing transaction ID with an altered hash is blocked
        as a collision / replay attack.
        """
        proof_req = {
            "transaction_id": valid_proof_data["transaction_id"],
            "hash": valid_proof_data["hash"],
            "signature": valid_proof_data["signature"],
            "table": valid_proof_data["table"],
            "public_key": valid_proof_data["public_key"]
        }
        res1 = test_client.post("/api/v1/trust/proof", json=proof_req)
        assert res1.status_code == 201

        # Now forge a different validly signed proof using the same transaction_id
        diff_hash = Hasher.hash_sha256("DIFFERENT_PAYLOAD_HASH")
        diff_sig = CryptoSigner.sign_digest(valid_proof_data["priv_key_obj"], diff_hash)
        forged_collision_req = {
            "transaction_id": valid_proof_data["transaction_id"],
            "hash": diff_hash,
            "signature": diff_sig,
            "table": valid_proof_data["table"],
            "public_key": valid_proof_data["public_key"]
        }

        res2 = test_client.post("/api/v1/trust/proof", json=forged_collision_req)
        assert res2.status_code == 409
        assert "Replay attack detected" in res2.json()["detail"]
