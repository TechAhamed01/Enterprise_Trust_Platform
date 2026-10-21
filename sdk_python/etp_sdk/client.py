import os
import requests
import logging

logger = logging.getLogger(__name__)

class SystemAClient:
    def __init__(self, endpoint_url: str = "http://localhost:8001/api/v1/trust/proof"):
        self.endpoint = endpoint_url
        self.session = requests.Session()

    def submit_proof(self, proof_data: dict) -> bool:
        if os.getenv("ETP_FABRIC_OFFLINE") == "1":
            return False
        try:
            response = self.session.post(self.endpoint, json=proof_data, timeout=0.5)
            response.raise_for_status()
            logger.info(f"Successfully submitted Trust Proof: {proof_data.get('transaction_id')}")
            return True
        except Exception as e:
            logger.debug(f"Failed to submit Trust Proof: {str(e)}")
            return False
