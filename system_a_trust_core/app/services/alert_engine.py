import uuid
import json
import logging
from datetime import datetime
from app.services.redis_adapter import redis_client

logger = logging.getLogger(__name__)

class AlertEngine:
    """
    Manages the ingestion and cataloging of security incidents.
    """
    def __init__(self):
        self.incident_prefix = "incident:"

    def create_incident(self, table: str, record_id: str, expected_state: dict, current_state: dict, severity: str = "CRITICAL"):
        incident_id = f"INC-{str(uuid.uuid4())[:8].upper()}"
        
        incident_data = {
            "incident_id": incident_id,
            "timestamp": datetime.utcnow().isoformat(),
            "table": table,
            "record_id": record_id,
            "expected_state": expected_state,
            "current_state": current_state,
            "severity": severity,
            "status": "OPEN"
        }
        
        if redis_client.client:
            try:
                # Store incident in Redis indefinitely
                redis_client.client.set(
                    name=f"{self.incident_prefix}{incident_id}",
                    value=json.dumps(incident_data)
                )
                logger.error(f"SECURITY INCIDENT LOGGED: {incident_id}")
            except Exception as e:
                logger.error(f"Failed to log incident to Redis: {e}")
        
        return incident_data

    def get_all_incidents(self):
        incidents = []
        if redis_client.client:
            try:
                keys = redis_client.client.keys(f"{self.incident_prefix}*")
                for key in keys:
                    data = redis_client.client.get(key)
                    if data:
                        incidents.append(json.loads(data))
            except Exception as e:
                logger.error(f"Failed to fetch incidents from Redis: {e}")
        
        # Sort by timestamp descending
        incidents.sort(key=lambda x: x.get("timestamp", ""), reverse=True)
        return incidents

alert_engine = AlertEngine()
