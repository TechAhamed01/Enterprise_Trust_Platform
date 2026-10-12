from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel
import sys
import os

# Add the sdk_python directory to sys.path so we can import etp_sdk
sdk_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../sdk_python"))
sys.path.append(sdk_path)

from etp_sdk.crypto_signer import CryptoSigner

from app.core.fabric_client import fabric_client
from app.services.redis_adapter import redis_client
from app.services.alert_engine import alert_engine
from app.config import settings

app = FastAPI(
    title=settings.PROJECT_NAME,
    description="Gateway to receive and verify Trust Proofs before submitting to Hyperledger Fabric",
    version="1.0.0"
)

class TrustProofRequest(BaseModel):
    transaction_id: str
    hash: str
    signature: str
    table: str
    public_key: str

@app.post(f"{settings.API_V1_STR}/trust/proof", status_code=status.HTTP_201_CREATED)
async def create_trust_proof(request: TrustProofRequest):
    """
    Receive a Trust Proof, verify its signature, and submit to the Fabric ledger.
    """
    # 1. Verify Signature
    try:
        # Load the PEM public key passed as a string
        pub_key_obj = CryptoSigner.load_public_key(request.public_key.encode('utf-8'))
        is_valid = CryptoSigner.verify_signature(pub_key_obj, request.signature, request.hash)
        
        if not is_valid:
            raise HTTPException(status_code=401, detail="Invalid cryptographic signature for the provided hash.")
    except Exception as e:
        raise HTTPException(status_code=401, detail=f"Signature verification failed: {str(e)}")

    # 2. Submit to Ledger
    try:
        proof_data = {
            "transaction_id": request.transaction_id,
            "hash": request.hash,
            "signature": request.signature,
            "table": request.table
        }
        result = fabric_client.submit_trust_proof(proof_data)
        
        # 3. Populate Redis Cache for fast subsequent reads
        redis_client.set_proof(request.transaction_id, proof_data)
        
        # Print exactly what the user is looking for in System A's terminal
        print(f"\n[{settings.PROJECT_NAME}] INFO:  Successfully submitted Trust Proof: {request.transaction_id}\n")
        
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Ledger submission failed: {str(e)}")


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

class IncidentReport(BaseModel):
    table: str
    record_id: str
    expected_state: dict
    current_state: dict

@app.post(f"{settings.API_V1_STR}/incidents", status_code=status.HTTP_201_CREATED)
async def report_incident(report: IncidentReport):
    """
    Ingest a security monitoring event (tampering detected).
    """
    incident = alert_engine.create_incident(
        table=report.table,
        record_id=report.record_id,
        expected_state=report.expected_state,
        current_state=report.current_state
    )
    return incident

@app.get(f"{settings.API_V1_STR}/incidents")
async def get_incidents():
    """
    Get all registered security incidents.
    """
    return alert_engine.get_all_incidents()

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app.main:app", host="0.0.0.0", port=8001, reload=True)
