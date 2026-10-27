"""
Security Regression Tests: Cryptographic Key Rotation & Stress Testing (Phase 16 Workstream 16.3)
Verifies:
- Key rotation lifecycle: Transitioning from Key V1 to Key V2 without disruption.
- Historical verification preservation: Proofs signed by Key V1 remain cryptographically valid and verifiable after rotation to Key V2.
- Key revocation enforcement: Revoked keys are rejected with HTTP 403 Forbidden for new proof submissions.
- Concurrent signing stress: High-throughput multithreaded signing and proof submission without corrupted signatures or race conditions.
- Strict protection of private keys: Ephemeral test keys are maintained in memory without writing secrets to Git.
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


def generate_signer_bundle():
    """Generates an in-memory SECP256k1 key bundle."""
    pem_priv, pem_pub = CryptoSigner.generate_key_pair()
    priv_key_obj = CryptoSigner.load_private_key(pem_priv)
    pub_key_obj = CryptoSigner.load_public_key(pem_pub)
    pub_key_pem = pem_pub.decode("utf-8")
    return {
        "pem_priv": pem_priv,
        "pem_pub": pem_pub,
        "priv_key_obj": priv_key_obj,
        "pub_key_obj": pub_key_obj,
        "pub_key_pem": pub_key_pem
    }


def create_signed_proof(signer_bundle, tx_id=None, operation="TRANSFER", amount="100.00"):
    tx_id = tx_id or f"TX-ROT-{uuid.uuid4().hex.upper()}"
    payload = {
        "transaction_id": tx_id,
        "operation": operation,
        "amount": amount
    }
    canonical_str = Canonicalizer.canonicalize(payload)
    digest = Hasher.hash_sha256(canonical_str)
    signature = CryptoSigner.sign_digest(signer_bundle["priv_key_obj"], digest)
    return {
        "transaction_id": tx_id,
        "hash": digest,
        "signature": signature,
        "table": "transactions",
        "public_key": signer_bundle["pub_key_pem"]
    }


class TestKeyRotationStressWorkstream16_3:
    """Workstream 16.3: Cryptographic Key Rotation & Stress Testing."""

    def test_key_rotation_lifecycle(self, test_client):
        """Verifies transitioning active signing from Key V1 to Key V2."""
        key_v1 = generate_signer_bundle()
        key_v2 = generate_signer_bundle()

        # Submit proof under V1
        proof_v1 = create_signed_proof(key_v1)
        res1 = test_client.post("/api/v1/trust/proof", json=proof_v1)
        assert res1.status_code == 201

        # Rotate to V2 and submit proof under V2
        proof_v2 = create_signed_proof(key_v2)
        res2 = test_client.post("/api/v1/trust/proof", json=proof_v2)
        assert res2.status_code == 201

        # Both proofs are queryable
        q1 = test_client.get(f"/api/v1/trust/proof/{proof_v1['transaction_id']}")
        assert q1.status_code == 200
        assert q1.json()["proof"]["transaction_id"] == proof_v1["transaction_id"]

        q2 = test_client.get(f"/api/v1/trust/proof/{proof_v2['transaction_id']}")
        assert q2.status_code == 200
        assert q2.json()["proof"]["transaction_id"] == proof_v2["transaction_id"]

    def test_historical_proof_verification_preserved_after_rotation(self, test_client):
        """
        Verifies that proofs signed by Key V1 remain cryptographically verifiable
        using public key V1 even after rotation to Key V2.
        """
        key_v1 = generate_signer_bundle()
        key_v2 = generate_signer_bundle()

        # Submit proof under V1
        proof_v1 = create_signed_proof(key_v1)
        res1 = test_client.post("/api/v1/trust/proof", json=proof_v1)
        assert res1.status_code == 201

        # Submit proof under V2
        proof_v2 = create_signed_proof(key_v2)
        res2 = test_client.post("/api/v1/trust/proof", json=proof_v2)
        assert res2.status_code == 201

        # 1. Historical verification: Proof V1 must verify against Key V1 public key
        assert CryptoSigner.verify_signature(
            key_v1["pub_key_obj"], proof_v1["signature"], proof_v1["hash"]
        ) is True

        # 2. Proof V2 must verify against Key V2 public key
        assert CryptoSigner.verify_signature(
            key_v2["pub_key_obj"], proof_v2["signature"], proof_v2["hash"]
        ) is True

        # 3. Cross-key negative verification: Proof V1 must NOT verify with Key V2 public key
        assert CryptoSigner.verify_signature(
            key_v2["pub_key_obj"], proof_v1["signature"], proof_v1["hash"]
        ) is False

        # 4. Cross-key negative verification: Proof V2 must NOT verify with Key V1 public key
        assert CryptoSigner.verify_signature(
            key_v1["pub_key_obj"], proof_v2["signature"], proof_v2["hash"]
        ) is False

    def test_revoked_key_rejection(self, test_client):
        """
        Verifies that revoking Key V1 immediately blocks any newly submitted proofs
        signed by Key V1 with HTTP 403 Forbidden.
        """
        key_v1 = generate_signer_bundle()
        key_v2 = generate_signer_bundle()

        # Step 1: Submit Proof 1 with Key V1 before revocation -> succeeds
        proof_1 = create_signed_proof(key_v1)
        res1 = test_client.post("/api/v1/trust/proof", json=proof_1)
        assert res1.status_code == 201

        # Step 2: Revoke Key V1
        revoke_res = test_client.post(
            "/api/v1/trust/keys/revoke",
            json={"public_key": key_v1["pub_key_pem"], "reason": "Scheduled quarterly key rotation"}
        )
        assert revoke_res.status_code == 200
        assert revoke_res.json()["status"] == "REVOKED"

        # Step 3: Check revocation status endpoint
        status_res = test_client.get(
            "/api/v1/trust/keys/status",
            params={"public_key": key_v1["pub_key_pem"]}
        )
        assert status_res.status_code == 200
        assert status_res.json()["is_revoked"] is True
        assert status_res.json()["status"] == "REVOKED"

        # Step 4: Attempt to submit a new proof signed with revoked Key V1 -> MUST be rejected with 403
        proof_2_revoked = create_signed_proof(key_v1)
        res2 = test_client.post("/api/v1/trust/proof", json=proof_2_revoked)
        assert res2.status_code == 403, f"Revoked key was not rejected: {res2.status_code} {res2.text}"
        assert "Public key has been revoked" in res2.json()["detail"]

        # Step 5: Active Key V2 continues to work normally
        proof_3_active = create_signed_proof(key_v2)
        res3 = test_client.post("/api/v1/trust/proof", json=proof_3_active)
        assert res3.status_code == 201

        # Step 6: Historical Proof 1 that was submitted before revocation remains queryable
        q1 = test_client.get(f"/api/v1/trust/proof/{proof_1['transaction_id']}")
        assert q1.status_code == 200

    def test_concurrent_signing_stress_under_rotation(self, test_client):
        """
        Stress test: Submits 25 unique proofs concurrently across 2 alternating keys.
        Verifies that all 25 are processed cleanly without corrupted signatures, race conditions, or dropped proofs.
        """
        signers = [generate_signer_bundle() for _ in range(3)]
        proofs = []
        for i in range(25):
            signer = signers[i % len(signers)]
            tx_id = f"TX-STRESS-{i:04d}-{uuid.uuid4().hex[:8].upper()}"
            proof = create_signed_proof(signer, tx_id=tx_id, amount=f"{10.0 + i:.2f}")
            proofs.append(proof)

        def submit_one(proof_dict):
            c = TestClient(app)
            return c.post("/api/v1/trust/proof", json=proof_dict)

        results = []
        with ThreadPoolExecutor(max_workers=8) as executor:
            futures = [executor.submit(submit_one, p) for p in proofs]
            for fut in as_completed(futures):
                results.append(fut.result())

        status_codes = [r.status_code for r in results]
        assert all(code == 201 for code in status_codes), (
            f"Expected all 25 submissions to return 201, got: {status_codes}"
        )

        # Confirm all 25 are retrievable
        for p in proofs:
            q = test_client.get(f"/api/v1/trust/proof/{p['transaction_id']}")
            assert q.status_code == 200
            assert q.json()["proof"]["hash"] == p["hash"]
