import uuid
import datetime
import json
from .models import SDKEvent
from .canonicalizer import Canonicalizer
from .hasher import Hasher
from .crypto_signer import CryptoSigner
from .client import SystemAClient

class DBInterceptor:
    def __init__(self, db_adapter, private_key_pem: bytes, public_key_pem: bytes, app_id="FINTECH_SYS_B"):
        self.db = db_adapter
        self.app_id = app_id
        self.client = SystemAClient()
        self.private_key_obj = CryptoSigner.load_private_key(private_key_pem)
        self.public_key_str = public_key_pem.decode('utf-8')

    def execute_and_protect(self, query: str, params: tuple, table: str, record_key: str, operation: str, payload_dict: dict):
        # 1. Execute DB Operation via standard adapter
        result = self.db.execute_query(query, params)
        
        # 2. Canonicalize Payload and Hash it
        canonical_str = Canonicalizer.canonicalize(payload_dict)
        digest_hex = Hasher.hash_sha256(canonical_str)
        
        # 3. Sign the digest
        signature_hex = CryptoSigner.sign_digest(self.private_key_obj, digest_hex)
        
        # 4. Create Proof Event Payload for System A
        tx_id = "SDK-" + str(uuid.uuid4())[:8].upper()
        
        proof_data = {
            "transaction_id": tx_id,
            "hash": digest_hex,
            "signature": signature_hex,
            "table": table,
            "public_key": self.public_key_str
        }
        
        # 5. Submit Proof to System A
        self.client.submit_proof(proof_data)
        
        return result
