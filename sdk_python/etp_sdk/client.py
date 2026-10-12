import requests
import logging

logger = logging.getLogger(__name__)

class SystemAClient:
    def __init__(self, endpoint_url: str = "http://localhost:8001/api/v1/trust/proof"):
        self.endpoint = endpoint_url

    def submit_proof(self, proof_data: dict) -> bool:
        try:
            response = requests.post(self.endpoint, json=proof_data)
            response.raise_for_status()
            logger.info(f"Successfully submitted Trust Proof: {proof_data.get('transaction_id')}")
            return True
        except Exception as e:
            logger.error(f"Failed to submit Trust Proof: {str(e)}")
            return False
