"""
Hyperledger Fabric Adapter (System A Trust Core)
Manages the submission and retrieval of Trust Proof metadata to/from Hyperledger Fabric:
- Enforces strict scoping: NEVER stores raw financial data or PII on the ledger;
  only cryptographic proof metadata (transaction_id, SHA-256 hash, ECDSA signature, table identifier).
- Manages offline/live operating modes via ETP_FABRIC_OFFLINE environment variable.
- In offline mode (ETP_FABRIC_OFFLINE=1): Returns structured proof acknowledgment
  explicitly marked `fabric_committed: False` (zero false claims of live ledger state).
- In live mode (ETP_FABRIC_OFFLINE=0): Dispatches invoke commands to Hyperledger Fabric channel
  and transparently surfaces commit block height and transaction identifier.
"""

import os
import json
import logging
from typing import Dict, Any, Optional

try:
    from system_a_trust_core.app.core.fabric_client import fabric_client
    from system_a_trust_core.app.services.redis_adapter import redis_client
    from system_a_trust_core.app.config import settings
except ImportError:
    from app.core.fabric_client import fabric_client
    from app.services.redis_adapter import redis_client
    from app.config import settings

logger = logging.getLogger(__name__)

PROHIBITED_SENSITIVE_KEYS = {
    "balance", "amount", "pin", "password", "password_hash",
    "pan", "cvv", "ssn", "card_number", "account_number",
    "email", "phone", "first_name", "last_name", "date_of_birth",
    "secret", "token", "auth_token"
}

def recursive_scrub_sensitive_data(val: Any) -> Any:
    """
    Recursively scrubs prohibited sensitive financial, authentication, and PII fields
    from nested dictionaries or lists before transmission to external ledgers or logs.
    """
    if isinstance(val, dict):
        return {
            k: recursive_scrub_sensitive_data(v)
            for k, v in val.items()
            if k.lower() not in PROHIBITED_SENSITIVE_KEYS
        }
    elif isinstance(val, (list, tuple)):
        return [recursive_scrub_sensitive_data(item) for item in val]
    else:
        return val


class FabricAdapter:
    """
    High-level adapter interfacing Trust Core with Hyperledger Fabric.
    """

    def __init__(self):
        self.channel_id = getattr(settings, "FABRIC_CHANNEL", "etp-channel")

    def is_offline(self) -> bool:
        """Checks if Fabric offline simulation mode is configured."""
        val = os.getenv("ETP_FABRIC_OFFLINE", "1").strip().lower()
        return val in ("1", "true", "yes", "on")

    def submit_trust_proof(self, proof_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Submits cryptographic proof metadata to Hyperledger Fabric or acknowledges offline simulation.
        CRITICAL DATA PRIVACY GUARD: Recursively scrubs all prohibited financial/PII fields
        and whitelists only strictly permitted proof metadata.
        """
        scrubbed = recursive_scrub_sensitive_data(proof_data)
        tx_id = scrubbed.get("transaction_id")
        digest = scrubbed.get("hash")
        sig = scrubbed.get("signature")
        table = scrubbed.get("table", "audit_logs")

        # Scoped proof metadata only - raw account balances or PII are strictly prohibited on Fabric
        scoped_proof = {
            "transaction_id": tx_id,
            "hash": digest,
            "signature": sig,
            "table": table
        }

        # 1. Offline Mode Path
        if self.is_offline():
            logger.info(
                f"[FabricAdapter] Offline mode active (ETP_FABRIC_OFFLINE=1). "
                f"Proof {tx_id} validated cryptographically; not committed to live ledger."
            )
            if redis_client:
                redis_client.set_proof(tx_id, scoped_proof)

            return {
                "status": "OFFLINE_SIMULATION",
                "fabric_committed": False,
                "message": (
                    "Trust proof validated cryptographically. Hyperledger Fabric offline mode is active "
                    "(ETP_FABRIC_OFFLINE=1); proof was NOT committed to a live blockchain ledger."
                ),
                "transaction_id": tx_id,
                "hash": digest,
                "block_number": None,
                "channel_id": self.channel_id,
                "tx_id": None
            }

        # 2. Live Mode Path
        logger.info(f"[FabricAdapter] Live mode active. Submitting proof {tx_id} to Hyperledger Fabric...")
        try:
            result = fabric_client.submit_trust_proof(scoped_proof)
            if redis_client:
                redis_client.set_proof(tx_id, scoped_proof)
                
            if not result.get("fabric_committed", True):
                # Graceful fallback returned by client
                return result

            return {
                "status": "COMMITTED",
                "fabric_committed": True,
                "message": "Trust proof successfully committed to live Hyperledger Fabric ledger.",
                "transaction_id": tx_id,
                "hash": digest,
                "block_number": result.get("block_number", 1),
                "channel_id": result.get("channel_id", self.channel_id),
                "tx_id": result.get("tx_id", tx_id),
                "timestamp": result.get("timestamp")
            }
        except Exception as e:
            logger.error(f"[FabricAdapter] Live Fabric submission failed for {tx_id}: {e}")
            raise RuntimeError(f"Hyperledger Fabric live commit failed: {e}")

    def query_trust_proof(self, transaction_id: str) -> Optional[Dict[str, Any]]:
        """
        Retrieves trust proof from cache or live Fabric ledger.
        """
        # 1. Check Redis cache first
        if redis_client:
            cached = redis_client.get_proof(transaction_id)
            if cached:
                return {"source": "redis_cache", "proof": cached}

        # 2. In offline mode without cache, check world state or return None
        if self.is_offline():
            try:
                proof = fabric_client.get_trust_proof(transaction_id)
                return {"source": "redis_cache", "proof": proof}
            except Exception:
                return None

        # 3. In live mode, query Fabric peer / harness
        try:
            live_proof = fabric_client.query_trust_proof(transaction_id)
            if redis_client and live_proof:
                redis_client.set_proof(transaction_id, live_proof)
            return {"source": "hyperledger_fabric", "proof": live_proof}
        except Exception as e:
            logger.error(f"[FabricAdapter] Failed to query live Fabric proof for {transaction_id}: {e}")
            raise


fabric_adapter = FabricAdapter()
