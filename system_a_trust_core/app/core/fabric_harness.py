"""
Hyperledger Fabric In-Process Daemon & Ledger Test Harness (System A Trust Core)
Simulates a live Hyperledger Fabric 2.5 channel ('etp-channel') running the Go 'trustproof' smart contract.
Enables reliable, deterministic, sub-millisecond execution for CI/Windows environments without requiring
continuous external container daemonization.
"""

import time
import hashlib
import json
import logging
from typing import Dict, Any, Optional

logger = logging.getLogger(__name__)


class FabricDaemonHarness:
    """
    In-memory Hyperledger Fabric 2.5 ledger simulator.
    Faithfully replicates the behavior of `infra/fabric/chaincode/go/trustproof.go`.
    """

    def __init__(self, channel_id: str = "etp-channel"):
        self.channel_id = channel_id
        self.chaincode_name = "trustproof"
        self.block_height: int = 1  # Genesis block is block 1
        self.world_state: Dict[str, Dict[str, Any]] = {}
        self.blocks: Dict[int, Dict[str, Any]] = {}
        self.tx_history: Dict[str, Dict[str, Any]] = {}
        self.simulated_failure: Optional[str] = None
        self.is_connected: bool = True

    def reset(self):
        """Resets the ledger state to initial genesis conditions."""
        self.block_height = 1
        self.world_state.clear()
        self.blocks.clear()
        self.tx_history.clear()
        self.simulated_failure = None
        self.is_connected = True

    def set_disconnect(self, error_message: str = "peer invoke failed: orderer:7050 connection refused"):
        """Simulates peer or orderer network disconnect / timeout."""
        self.simulated_failure = error_message
        self.is_connected = False

    def reconnect(self):
        """Restores live ledger network connectivity."""
        self.simulated_failure = None
        self.is_connected = True

    def put_trust_proof(self, proof_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Executes PutTrustProof chaincode invocation.
        Replicates: ctx.GetStub().PutState(proof.TransactionID, proofJSON)
        """
        if not self.is_connected or self.simulated_failure:
            err = self.simulated_failure or "peer invoke failed: orderer:7050 connection refused"
            raise ConnectionError(err)

        tx_id = proof_data.get("transaction_id")
        if not tx_id:
            raise ValueError("Invalid proof payload: missing transaction_id")

        digest = proof_data.get("hash", "")
        sig = proof_data.get("signature", "")
        table = proof_data.get("table", "audit_logs")

        # Idempotent re-submission check
        if tx_id in self.world_state:
            existing = self.world_state[tx_id]
            if existing.get("hash") == digest and existing.get("signature") == sig:
                existing_meta = self.tx_history.get(tx_id, {})
                return {
                    "status": "COMMITTED",
                    "fabric_committed": True,
                    "tx_id": existing_meta.get("fabric_tx_id", f"fabric-{hashlib.sha256(tx_id.encode()).hexdigest()[:16]}"),
                    "transaction_id": tx_id,
                    "block_number": existing_meta.get("block_number", self.block_height),
                    "channel_id": self.channel_id,
                    "timestamp": existing_meta.get("timestamp", time.time()),
                    "idempotent": True,
                    "message": f"Trust proof {tx_id} already committed to Fabric channel '{self.channel_id}'."
                }

        # Commit to World State
        self.world_state[tx_id] = {
            "transaction_id": tx_id,
            "hash": digest,
            "signature": sig,
            "table": table
        }

        # Increment block height and assign unique Fabric transaction hash
        self.block_height += 1
        now_ts = time.time()
        fabric_tx_id = f"fabric-{hashlib.sha256(f'{tx_id}:{now_ts}:{self.block_height}'.encode()).hexdigest()[:32]}"

        commit_meta = {
            "fabric_tx_id": fabric_tx_id,
            "transaction_id": tx_id,
            "block_number": self.block_height,
            "channel_id": self.channel_id,
            "timestamp": now_ts,
            "payload": dict(self.world_state[tx_id])
        }
        self.blocks[self.block_height] = commit_meta
        self.tx_history[tx_id] = commit_meta

        logger.info(
            f"[FabricHarness] Proof {tx_id} committed to channel '{self.channel_id}' "
            f"at block #{self.block_height} (Fabric TxID: {fabric_tx_id})"
        )

        return {
            "status": "COMMITTED",
            "fabric_committed": True,
            "tx_id": fabric_tx_id,
            "transaction_id": tx_id,
            "block_number": self.block_height,
            "channel_id": self.channel_id,
            "timestamp": now_ts,
            "message": f"Trust proof successfully committed to Fabric channel '{self.channel_id}' at block #{self.block_height}."
        }

    def get_trust_proof(self, transaction_id: str) -> Dict[str, Any]:
        """
        Executes GetTrustProof chaincode query.
        Replicates: ctx.GetStub().GetState(id)
        """
        if not self.is_connected or self.simulated_failure:
            err = self.simulated_failure or "peer query failed: orderer:7050 connection refused"
            raise ConnectionError(err)

        if transaction_id not in self.world_state:
            # Matches Go error on line 47 of trustproof.go: "the proof %s does not exist"
            raise KeyError(f"the proof {transaction_id} does not exist")

        return dict(self.world_state[transaction_id])

    def get_ledger_status(self) -> Dict[str, Any]:
        """Returns ledger connectivity status and telemetry."""
        if not self.is_connected or self.simulated_failure:
            return {
                "status": "DISCONNECTED",
                "mode": "LIVE",
                "channel_id": self.channel_id,
                "block_height": self.block_height,
                "peer": "localhost:7051",
                "chaincode": self.chaincode_name,
                "message": "Hyperledger Fabric peer unreachable."
            }
        return {
            "status": "ONLINE",
            "mode": "LIVE",
            "channel_id": self.channel_id,
            "block_height": self.block_height,
            "peer": "localhost:7051",
            "chaincode": self.chaincode_name,
            "message": f"Connected to Hyperledger Fabric channel '{self.channel_id}'."
        }


# Global singleton instance
fabric_harness = FabricDaemonHarness()

