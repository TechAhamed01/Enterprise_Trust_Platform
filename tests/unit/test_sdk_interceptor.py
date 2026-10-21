import sys
import os
import pytest

# Ensure we can import sdk_python
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from sdk_python.etp_sdk.interceptor import DBInterceptor
from sdk_python.etp_sdk.crypto_signer import CryptoSigner

class MockDBAdapter:
    def __init__(self):
        self.queries = []
        
    def execute_query(self, query, params):
        self.queries.append((query, params))
        return [{"status": "success"}]

def test_interceptor_wraps_crud():
    mock_db = MockDBAdapter()
    priv_pem, pub_pem = CryptoSigner.generate_key_pair()
    interceptor = DBInterceptor(mock_db, priv_pem, pub_pem)
    
    # Track submitted proof payload
    submitted_proofs = []
    interceptor.client.submit_proof = lambda proof_data: submitted_proofs.append(proof_data) or True
    
    query = "UPDATE bank_accounts SET balance = %s WHERE account_id = %s"
    params = (5000.0, "ACC1023")
    payload = {"balance": 5000.0}
    
    # Simulate an intercepted update
    res = interceptor.execute_and_protect(
        query=query, 
        params=params, 
        table="bank_accounts", 
        record_key="ACC1023", 
        operation="UPDATE", 
        payload_dict=payload
    )
    
    # Assert underlying DB adapter was successfully called with the right query
    assert len(mock_db.queries) == 1
    assert mock_db.queries[0][0] == query
    assert mock_db.queries[0][1] == params
    
    # Assert return result passes through correctly
    assert res == [{"status": "success"}]
    
    # Assert proof payload was properly generated and signed
    assert len(submitted_proofs) == 1
    proof = submitted_proofs[0]
    assert proof["table"] == "bank_accounts"
    assert "transaction_id" in proof
    assert "hash" in proof
    assert "signature" in proof
    assert proof["public_key"] == pub_pem.decode("utf-8")
    
    # Mathematically verify the generated signature against the generated hash
    pub_key_obj = CryptoSigner.load_public_key(pub_pem)
    is_valid = CryptoSigner.verify_signature(pub_key_obj, proof["signature"], proof["hash"])
    assert is_valid is True
    
    print("Interceptor successfully wrapped DB execution, generated canonical hash, and applied valid ECDSA signature.")
