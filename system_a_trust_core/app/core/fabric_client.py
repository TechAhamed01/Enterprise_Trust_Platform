import json
import subprocess
import logging
try:
    from system_a_trust_core.app.config import settings
except ImportError:
    from app.config import settings

logger = logging.getLogger(__name__)

class FabricClient:
    def __init__(self):
        self.test_network_path = settings.FABRIC_TEST_NETWORK_PATH

    def _build_invoke_command(self, payload: dict) -> str:
        payload_str = json.dumps(json.dumps(payload))
        args_str = f'{{"function":"PutTrustProof","Args":[{payload_str}]}}'
        
        peer_bin = "/mnt/c/Enterprise-Trust-Platform/fabric-samples/bin/peer"
        base_path = "/mnt/c/Enterprise-Trust-Platform/fabric-samples/test-network"
        org1_ca = f"{base_path}/organizations/peerOrganizations/org1.example.com/peers/peer0.org1.example.com/tls/ca.crt"
        org2_ca = f"{base_path}/organizations/peerOrganizations/org2.example.com/peers/peer0.org2.example.com/tls/ca.crt"
        orderer_ca = f"{base_path}/organizations/ordererOrganizations/example.com/orderers/orderer.example.com/msp/tlscacerts/tlsca.example.com-cert.pem"
        
        cmd = (
            f"export FABRIC_CFG_PATH=\"/mnt/c/Enterprise-Trust-Platform/fabric-samples/config/\" && "
            f"export CORE_PEER_TLS_ENABLED=true && "
            f"export CORE_PEER_LOCALMSPID=\"{settings.FABRIC_ORG_MSP}\" && "
            f"export CORE_PEER_TLS_ROOTCERT_FILE=\"{org1_ca}\" && "
            f"export CORE_PEER_MSPCONFIGPATH=\"{base_path}/organizations/peerOrganizations/org1.example.com/users/Admin@org1.example.com/msp\" && "
            f"export CORE_PEER_ADDRESS=\"{settings.FABRIC_PEER}\" && "
            f"{peer_bin} chaincode invoke -o {settings.FABRIC_ORDERER} --ordererTLSHostnameOverride {settings.FABRIC_ORDERER_HOSTNAME} --tls --cafile \"{orderer_ca}\" "
            f"--peerAddresses localhost:7051 --tlsRootCertFiles \"{org1_ca}\" "
            f"--peerAddresses localhost:9051 --tlsRootCertFiles \"{org2_ca}\" "
            f"-C {settings.FABRIC_CHANNEL} -n {settings.FABRIC_CHAINCODE} -c '{args_str}'"
        )
        return cmd

    def _build_query_command(self, transaction_id: str) -> str:
        args_str = f'{{"function":"GetTrustProof","Args":["{transaction_id}"]}}'
        
        peer_bin = "/mnt/c/Enterprise-Trust-Platform/fabric-samples/bin/peer"
        base_path = "/mnt/c/Enterprise-Trust-Platform/fabric-samples/test-network"
        
        cmd = (
            f"export FABRIC_CFG_PATH=\"/mnt/c/Enterprise-Trust-Platform/fabric-samples/config/\" && "
            f"export CORE_PEER_TLS_ENABLED=true && "
            f"export CORE_PEER_LOCALMSPID=\"{settings.FABRIC_ORG_MSP}\" && "
            f"export CORE_PEER_TLS_ROOTCERT_FILE=\"{base_path}/organizations/peerOrganizations/org1.example.com/peers/peer0.org1.example.com/tls/ca.crt\" && "
            f"export CORE_PEER_MSPCONFIGPATH=\"{base_path}/organizations/peerOrganizations/org1.example.com/users/Admin@org1.example.com/msp\" && "
            f"export CORE_PEER_ADDRESS=\"{settings.FABRIC_PEER}\" && "
            f"{peer_bin} chaincode query -C {settings.FABRIC_CHANNEL} -n {settings.FABRIC_CHAINCODE} -c '{args_str}'"
        )
        return cmd

    def submit_trust_proof(self, proof_data: dict) -> dict:
        bash_cmd = self._build_invoke_command(proof_data)
        
        # Execute the command via WSL
        result = subprocess.run(["wsl", "-d", "Ubuntu", "bash", "-c", bash_cmd], capture_output=True, text=True)
        
        if result.returncode != 0:
            logger.error(f"Fabric invoke failed: {result.stderr}")
            raise Exception(f"Failed to submit to Fabric: {result.stderr}")
            
        return {"status": "success", "message": "Trust proof submitted to ledger", "tx_id": proof_data.get("transaction_id")}

    def query_trust_proof(self, transaction_id: str) -> dict:
        bash_cmd = self._build_query_command(transaction_id)
        
        result = subprocess.run(["wsl", "-d", "Ubuntu", "bash", "-c", bash_cmd], capture_output=True, text=True)
        
        if result.returncode != 0:
            logger.error(f"Fabric query failed: {result.stderr}")
            raise Exception(f"Failed to query Fabric: {result.stderr}")
            
        try:
            return json.loads(result.stdout.strip())
        except Exception:
            return {"raw_response": result.stdout.strip()}

fabric_client = FabricClient()
