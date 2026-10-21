import sys
import os

# Ensure sdk_python is in sys.path
sdk_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../sdk_python"))
if sdk_path not in sys.path:
    sys.path.append(sdk_path)

from etp_sdk.interceptor import DBInterceptor
from etp_sdk.crypto_signer import CryptoSigner
import json
import socket
from app.db.connection import DatabaseAdapter

class AuditLogger:
    def __init__(self):
        self.db = DatabaseAdapter()
        
        # Load or initialize persistent SECP256k1 key pair for System B
        project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../"))
        priv_key_path = os.path.join(project_root, "infra", "crypto", "keys", "system_b_private.pem")
        pub_key_path = os.path.join(project_root, "infra", "crypto", "keys", "system_b_public.pem")
        priv, pub = CryptoSigner.get_or_create_key_pair(priv_key_path, pub_key_path)
        
        self.interceptor = DBInterceptor(
            db_adapter=self.db,
            private_key_pem=priv,
            public_key_pem=pub,
            app_id="SYSTEM_B_FINTECH"
        )

    def _get_local_ip(self):
        try:
            return socket.gethostbyname(socket.gethostname())
        except Exception:
            return "127.0.0.1"

    def log_event(self, user_id, session_id, operation, target_table, target_record_id, old_value=None, new_value=None):
        query = """
            INSERT INTO audit_logs (
                session_id, user_id, operation, target_table, target_record_id, 
                old_value, new_value, ip_address
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        """
        old_val_json = json.dumps(old_value) if old_value else None
        new_val_json = json.dumps(new_value) if new_value else None
        
        # The payload to be signed and protected
        payload = {
            "session_id": session_id,
            "user_id": user_id,
            "operation": operation,
            "target_record_id": target_record_id,
            "old_value": old_value,
            "new_value": new_value
        }
        
        # Use a background thread so the UI doesn't freeze waiting for the Blockchain
        import threading
        
        def run_in_background():
            try:
                self.interceptor.execute_and_protect(
                    query=query,
                    params=(session_id, user_id, operation, target_table, target_record_id, old_val_json, new_val_json, self._get_local_ip()),
                    table=target_table,
                    record_key=target_record_id,
                    operation=operation,
                    payload_dict=payload
                )
            except Exception as e:
                print(f"Failed to submit audit log in background: {e}")
                
        threading.Thread(target=run_in_background, daemon=True).start()
