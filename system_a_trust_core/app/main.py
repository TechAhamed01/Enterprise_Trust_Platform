from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel
import sys
import os

# Add the sdk_python directory to sys.path so we can import etp_sdk
sdk_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../sdk_python"))
sys.path.append(sdk_path)

try:
    from system_a_trust_core.app.core.crypto_signer import CryptoSigner
    from system_a_trust_core.app.core.fabric_client import fabric_client
    from system_a_trust_core.app.services.fabric_adapter import fabric_adapter
    from system_a_trust_core.app.services.redis_adapter import redis_client
    from system_a_trust_core.app.services.alert_engine import alert_engine
    from system_a_trust_core.app.services.remediation_service import remediation_service
    from system_a_trust_core.app.config import settings
except ImportError:
    from app.core.crypto_signer import CryptoSigner
    from app.core.fabric_client import fabric_client
    from app.services.fabric_adapter import fabric_adapter
    from app.services.redis_adapter import redis_client
    from app.services.alert_engine import alert_engine
    from app.services.remediation_service import remediation_service
    from app.config import settings

app = FastAPI(
    title=settings.PROJECT_NAME,
    description="Gateway to receive and verify Trust Proofs before submitting to Hyperledger Fabric",
    version="1.0.0"
)

from typing import Optional

class TrustProofRequest(BaseModel):
    transaction_id: str
    hash: str
    signature: str
    table: str
    public_key: str

class RevokeKeyRequest(BaseModel):
    public_key: str
    reason: Optional[str] = "Key rotation or compromise"

@app.post(f"{settings.API_V1_STR}/trust/proof", status_code=status.HTTP_201_CREATED)
async def create_trust_proof(request: TrustProofRequest):
    """
    Receive a Trust Proof, verify its signature, protect against replay, and submit to the Fabric ledger.
    """
    # 0. Check Key Revocation (Workstream 16.2 & 16.3)
    if redis_client.is_key_revoked(request.public_key):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Public key has been revoked. Proof submission rejected."
        )

    # 1. Verify Signature
    try:
        pub_key_obj = CryptoSigner.load_public_key(request.public_key.encode('utf-8'))
        is_valid = CryptoSigner.verify_signature(pub_key_obj, request.signature, request.hash)
        
        if not is_valid:
            raise HTTPException(status_code=401, detail="Invalid cryptographic signature for the provided hash.")
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=401, detail=f"Signature verification failed: {str(e)}")

    # 2. Replay Protection & Atomic Slot Claim (Workstream 16.2)
    if not redis_client.claim_proof_slot(request.transaction_id):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Replay attack detected: Transaction {request.transaction_id} already exists on ledger."
        )

    # 3. Submit to Ledger via FabricAdapter (supports offline simulation and live mode)
    try:
        proof_data = {
            "transaction_id": request.transaction_id,
            "hash": request.hash,
            "signature": request.signature,
            "table": request.table,
            "public_key": request.public_key
        }
        result = fabric_adapter.submit_trust_proof(proof_data)
        
        print(f"\n[{settings.PROJECT_NAME}] INFO: Processed Trust Proof: {request.transaction_id} (Status: {result.get('status')})\n")
        return result
    except RuntimeError as re:
        # Phase 19 Graceful Fallback: Fabric peer unreachable / timeout
        # Caches proof locally in Redis without dropping request, sets fabric_committed=False
        print(f"\n[{settings.PROJECT_NAME}] WARN: Live Fabric commit failed: {re}. Activating resilient fallback to Redis.\n")
        fallback_data = {
            "transaction_id": request.transaction_id,
            "hash": request.hash,
            "signature": request.signature,
            "table": request.table
        }
        if redis_client:
            redis_client.set_proof(request.transaction_id, fallback_data)
            
        return {
            "status": "FALLBACK_CACHED",
            "fabric_committed": False,
            "message": f"Hyperledger Fabric peer unreachable ({str(re)}). Gracefully fell back to local cache.",
            "transaction_id": request.transaction_id,
            "hash": request.hash,
            "block_number": None,
            "channel_id": getattr(settings, "FABRIC_CHANNEL", "etp-channel"),
            "tx_id": request.transaction_id,
            "fallback_reason": str(re)
        }
    except Exception as e:
        redis_client.release_proof_slot(request.transaction_id)
        raise HTTPException(status_code=500, detail=f"Internal ledger adapter error: {str(e)}")


@app.post(f"{settings.API_V1_STR}/trust/keys/revoke", status_code=status.HTTP_200_OK)
async def revoke_key(request: RevokeKeyRequest):
    """
    Revokes an active public key (Workstream 16.3).
    """
    redis_client.revoke_public_key(request.public_key)
    return {
        "status": "REVOKED",
        "message": "Public key successfully added to revocation registry.",
        "reason": request.reason
    }


@app.get(f"{settings.API_V1_STR}/trust/keys/status")
async def check_key_status(public_key: str):
    is_revoked = redis_client.is_key_revoked(public_key)
    return {
        "public_key": public_key,
        "is_revoked": is_revoked,
        "status": "REVOKED" if is_revoked else "ACTIVE"
    }


@app.get(f"{settings.API_V1_STR}/trust/proof/{{transaction_id}}")
async def get_trust_proof(transaction_id: str):
    """
    Retrieve a Trust Proof from the Fabric ledger, using Redis cache for sub-millisecond lookups.
    """
    # 1. Check Cache
    cached_proof = redis_client.get_proof(transaction_id)
    if cached_proof:
        return {"source": "redis_cache", "proof": cached_proof}

    # 2. Fetch from Ledger on Miss
    try:
        fabric_proof = fabric_client.query_trust_proof(transaction_id)
        
        # 3. Populate Cache
        redis_client.set_proof(transaction_id, fabric_proof)
        
        return {"source": "hyperledger_fabric", "proof": fabric_proof}
    except Exception as e:
        raise HTTPException(status_code=404, detail=f"Proof not found or error occurred: {str(e)}")


@app.get(f"{settings.API_V1_STR}/trust/ledger/status", status_code=status.HTTP_200_OK)
async def get_ledger_status():
    """
    Returns live Hyperledger Fabric ledger telemetry, channel ID, block height, and connectivity status.
    """
    return fabric_client.get_ledger_status()

class IncidentReport(BaseModel):
    table: str
    record_id: str
    expected_state: Optional[dict] = None
    current_state: Optional[dict] = None
    incident_type: Optional[str] = "UPDATE_TAMPER"
    severity: Optional[str] = "CRITICAL"

@app.post(f"{settings.API_V1_STR}/incidents", status_code=status.HTTP_201_CREATED)
async def report_incident(report: IncidentReport):
    """
    Ingest a security monitoring event (tampering detected).
    """
    incident = alert_engine.create_incident(
        table=report.table,
        record_id=report.record_id,
        expected_state=report.expected_state,
        current_state=report.current_state,
        severity=report.severity or "CRITICAL",
        incident_type=report.incident_type or "UPDATE_TAMPER"
    )
    return incident

@app.get(f"{settings.API_V1_STR}/incidents")
async def get_incidents():
    """
    Get all registered security incidents.
    """
    return alert_engine.get_all_incidents()

@app.delete(f"{settings.API_V1_STR}/incidents", status_code=status.HTTP_200_OK)
async def clear_incidents_endpoint(only_resolved: bool = False):
    """
    Clear security incidents from Redis and memory (demo maintenance).
    """
    alert_engine.clear_incidents(only_resolved=only_resolved)
    return {"message": "Incidents cleared successfully", "only_resolved": only_resolved}

@app.get(f"{settings.API_V1_STR}/incidents/{{incident_id}}")
async def get_incident(incident_id: str):
    """
    Get details of a specific security incident by ID.
    """
    incident = alert_engine.get_incident(incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found.")
    return incident

@app.post(f"{settings.API_V1_STR}/incidents/{{incident_id}}/revert", status_code=status.HTTP_200_OK)
async def revert_incident_endpoint(incident_id: str):
    """
    Revert the database record back to its authoritative, cryptographically signed snapshot atomically.
    """
    return remediation_service.revert_incident(incident_id)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app.main:app", host="0.0.0.0", port=8001, reload=True)
