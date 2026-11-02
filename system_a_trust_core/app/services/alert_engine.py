"""
Security Incident & Alert Engine (Phase 15-E Monitoring Hardening)
Manages the ingestion, stable fingerprinting, deduplication, and lifecycle tracking of security incidents:
- Generates stable, deterministic discrepancy fingerprints from (table, record_id, expected_state, current_state).
- Deduplicates repeated polling alerts for the same underlying discrepancy to prevent SOC dashboard flooding.
- Re-alert policy: Re-alerts when discrepancy materially changes or when configurable cooldown period elapses.
- Does not suppress distinct incidents on the same account if discrepancy attributes differ.
- Preserves first_seen, last_seen, occurrence count, and detection evidence.
- Dual-tier persistence: Primary Redis cache with thread-safe in-memory fallback.
- Explicit disclaimer: A discrepancy is evidence of state divergence, not proof of malicious intent or attacker identity.
"""

import uuid
import json
import logging
import threading
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional

try:
    from system_a_trust_core.app.core.canonicalizer import Canonicalizer
    from system_a_trust_core.app.core.hasher import Hasher
    from system_a_trust_core.app.services.redis_adapter import redis_client
except ImportError:
    from app.core.canonicalizer import Canonicalizer
    from app.core.hasher import Hasher
    from app.services.redis_adapter import redis_client

logger = logging.getLogger(__name__)

DEFAULT_RE_ALERT_COOLDOWN_SECONDS = 300  # 5 minutes

class AlertEngine:
    """
    Hardened Alert & Incident Engine with discrepancy fingerprinting and intelligent deduplication.
    """

    def __init__(self, re_alert_cooldown_seconds: int = DEFAULT_RE_ALERT_COOLDOWN_SECONDS):
        self.incident_prefix = "incident:"
        self.fp_prefix = "incident_fp:"
        self.re_alert_cooldown = re_alert_cooldown_seconds
        self._lock = threading.Lock()
        # In-memory storage fallback when Redis is absent
        self._memory_incidents: Dict[str, Dict[str, Any]] = {}
        self._memory_fps: Dict[str, str] = {}

    def compute_fingerprint(
        self,
        table: str,
        record_id: str,
        expected_state: Optional[Dict[str, Any]] = None,
        current_state: Optional[Dict[str, Any]] = None,
        incident_type: str = "UPDATE_TAMPER"
    ) -> str:
        """
        Computes a stable, deterministic full 64-character SHA-256 hexadecimal fingerprint
        from the canonicalized discrepancy parameters.
        Using the full 64-character SHA-256 digest provides 256-bit collision resistance,
        eliminating birthday-bound collision risks inherent in truncated digests.
        """
        payload = {
            "table": str(table).strip(),
            "record_id": str(record_id).strip(),
            "expected_state": expected_state or {},
            "current_state": current_state or {}
        }
        if incident_type != "UPDATE_TAMPER":
            payload["incident_type"] = incident_type

        canonical_str = Canonicalizer.canonicalize(payload)
        return Hasher.hash_sha256(canonical_str)

    def create_incident(
        self,
        table: str,
        record_id: str,
        expected_state: Optional[Dict[str, Any]] = None,
        current_state: Optional[Dict[str, Any]] = None,
        severity: str = "CRITICAL",
        incident_type: str = "UPDATE_TAMPER"
    ) -> Dict[str, Any]:
        """
        Ingests a state discrepancy detection event.
        If an active incident with the identical fingerprint exists within the cooldown window,
        updates occurrence count and last_seen timestamp rather than spamming duplicate alerts.
        """
        fp = self.compute_fingerprint(table, record_id, expected_state, current_state, incident_type)
        now_dt = datetime.now(timezone.utc)
        now_iso = now_dt.isoformat()
        fp_key = f"{self.fp_prefix}{table}:{record_id}:{fp}"

        with self._lock:
            # 1. Check for existing open incident with identical fingerprint
            existing_id = None
            if redis_client and redis_client.client:
                try:
                    existing_id = redis_client.client.get(fp_key)
                except Exception as e:
                    logger.debug(f"Redis get failed for fingerprint {fp_key}: {e}")
            if not existing_id:
                existing_id = self._memory_fps.get(fp_key)

            if existing_id:
                # Retrieve existing incident
                existing_data = None
                inc_key = f"{self.incident_prefix}{existing_id}"
                if redis_client and redis_client.client:
                    try:
                        raw = redis_client.client.get(inc_key)
                        if raw:
                            existing_data = json.loads(raw)
                    except Exception as e:
                        logger.debug(f"Redis get failed for incident {inc_key}: {e}")
                if not existing_data:
                    existing_data = self._memory_incidents.get(existing_id)

                if existing_data and existing_data.get("status") == "OPEN":
                    # Check re-alert policy cooldown
                    last_alert_str = existing_data.get("last_alert_at", existing_data.get("first_seen", now_iso))
                    try:
                        last_alert_dt = datetime.fromisoformat(last_alert_str)
                        if last_alert_dt.tzinfo is None:
                            last_alert_dt = last_alert_dt.replace(tzinfo=timezone.utc)
                        elapsed = (now_dt - last_alert_dt).total_seconds()
                    except Exception:
                        elapsed = 0

                    existing_data["occurrence_count"] = existing_data.get("occurrence_count", 1) + 1
                    existing_data["last_seen"] = now_iso

                    if elapsed >= self.re_alert_cooldown:
                        # Cooldown elapsed -> trigger formal re-alert
                        existing_data["last_alert_at"] = now_iso
                        existing_data["re_alert_count"] = existing_data.get("re_alert_count", 0) + 1
                        existing_data["deduplicated"] = False
                        existing_data["re_alerted"] = True
                        logger.warning(
                            f"[AlertEngine] RE-ALERT for incident {existing_id} on {table}:{record_id} "
                            f"(cooldown {self.re_alert_cooldown}s elapsed, occurrences: {existing_data['occurrence_count']})"
                        )
                    else:
                        # Within cooldown -> deduplicate and suppress alert notification
                        existing_data["deduplicated"] = True
                        existing_data["re_alerted"] = False
                        logger.info(
                            f"[AlertEngine] Suppressed duplicate alert for {existing_id} on {table}:{record_id} "
                            f"(occurrence #{existing_data['occurrence_count']})"
                        )

                    # Update storage
                    if redis_client and redis_client.client:
                        try:
                            redis_client.client.set(inc_key, json.dumps(existing_data))
                        except Exception as e:
                            logger.error(f"Failed to update incident in Redis: {e}")
                    self._memory_incidents[existing_id] = existing_data
                    return existing_data

            # 2. New Discrepancy Fingerprint -> Create New Distinct Incident
            incident_id = f"INC-{str(uuid.uuid4())[:8].upper()}"
            incident_data = {
                "incident_id": incident_id,
                "incident_type": incident_type,
                "fingerprint": fp,
                "timestamp": now_iso,
                "first_seen": now_iso,
                "last_seen": now_iso,
                "last_alert_at": now_iso,
                "occurrence_count": 1,
                "re_alert_count": 0,
                "table": table,
                "record_id": str(record_id),
                "expected_state": expected_state,
                "current_state": current_state,
                "severity": severity,
                "status": "OPEN",
                "deduplicated": False,
                "re_alerted": False,
                "disclaimer": (
                    "State discrepancy signal detected between audit trail and database record; "
                    "does not constitute proof of malicious intent or attacker identity."
                )
            }

            inc_key = f"{self.incident_prefix}{incident_id}"
            if redis_client and redis_client.client:
                try:
                    redis_client.client.set(inc_key, json.dumps(incident_data))
                    # Retain fingerprint index with 24-hour expiration
                    redis_client.client.set(fp_key, incident_id, ex=86400)
                    logger.error(f"NEW SECURITY INCIDENT LOGGED: {incident_id} (Fingerprint: {fp})")
                except Exception as e:
                    logger.error(f"Failed to log incident to Redis: {e}")

            self._memory_incidents[incident_id] = incident_data
            self._memory_fps[fp_key] = incident_id

            return incident_data

    def get_all_incidents(self) -> List[Dict[str, Any]]:
        """
        Retrieves all registered incidents, sorted by last_seen descending.
        Optimized with mget batch querying to eliminate lock contention.
        """
        incidents_map = {}
        with self._lock:
            # 1. From Redis via high-performance mget batching
            if redis_client and redis_client.client:
                try:
                    keys = redis_client.client.keys(f"{self.incident_prefix}*")
                    if keys:
                        chunk_size = 500
                        for i in range(0, len(keys), chunk_size):
                            chunk_keys = keys[i:i + chunk_size]
                            raw_items = redis_client.client.mget(chunk_keys)
                            for raw in raw_items:
                                if raw:
                                    try:
                                        item = json.loads(raw)
                                        incidents_map[item["incident_id"]] = item
                                    except Exception:
                                        pass
                except Exception as e:
                    logger.error(f"Failed to fetch incidents from Redis: {e}")

            # 2. Supplement from in-memory fallback
            for inc_id, data in self._memory_incidents.items():
                if inc_id not in incidents_map:
                    incidents_map[inc_id] = data

        result = list(incidents_map.values())
        result.sort(key=lambda x: x.get("last_seen", x.get("timestamp", "")), reverse=True)
        return result

    def clear_incidents(self, only_resolved: bool = False):
        """Purges incidents from Redis and memory (useful for demo cleanups)."""
        with self._lock:
            if redis_client and redis_client.client:
                try:
                    keys = redis_client.client.keys(f"{self.incident_prefix}*")
                    for k in keys:
                        if only_resolved:
                            raw = redis_client.client.get(k)
                            if raw:
                                data = json.loads(raw)
                                if data.get("status") in ("RESOLVED", "REVERTED"):
                                    redis_client.client.delete(k)
                        else:
                            redis_client.client.delete(k)

                    if not only_resolved:
                        fp_keys = redis_client.client.keys(f"{self.fp_prefix}*")
                        for k in fp_keys:
                            redis_client.client.delete(k)
                except Exception as e:
                    logger.error(f"Error purging incidents in Redis: {e}")

            if only_resolved:
                self._memory_incidents = {
                    k: v for k, v in self._memory_incidents.items()
                    if v.get("status") not in ("RESOLVED", "REVERTED")
                }
            else:
                self._memory_incidents.clear()
                self._memory_fps.clear()

    def get_incident(self, incident_id: str) -> Optional[Dict[str, Any]]:
        """
        Retrieves a single incident by its ID, checking Redis first, then in-memory fallback.
        """
        inc_key = f"{self.incident_prefix}{incident_id}"
        with self._lock:
            if redis_client and redis_client.client:
                try:
                    raw = redis_client.client.get(inc_key)
                    if raw:
                        return json.loads(raw)
                except Exception as e:
                    logger.debug(f"Redis get failed for incident {inc_key}: {e}")

            if incident_id in self._memory_incidents:
                return dict(self._memory_incidents[incident_id])
        return None

    def update_incident_status(
        self,
        incident_id: str,
        status: str,
        remediation_metadata: Optional[Dict[str, Any]] = None
    ) -> Optional[Dict[str, Any]]:
        """
        Updates the lifecycle status and remediation metadata of an incident.
        """
        inc_key = f"{self.incident_prefix}{incident_id}"
        now_iso = datetime.now(timezone.utc).isoformat()

        with self._lock:
            incident = None
            if redis_client and redis_client.client:
                try:
                    raw = redis_client.client.get(inc_key)
                    if raw:
                        incident = json.loads(raw)
                except Exception as e:
                    logger.debug(f"Redis get failed for incident {inc_key}: {e}")

            if not incident:
                incident = self._memory_incidents.get(incident_id)

            if not incident:
                return None

            incident["status"] = status
            incident["updated_at"] = now_iso
            if status in ("RESOLVED", "REVERTED"):
                incident["resolved_at"] = now_iso
            if remediation_metadata:
                incident["remediation"] = remediation_metadata

            if redis_client and redis_client.client:
                try:
                    redis_client.client.set(inc_key, json.dumps(incident))
                except Exception as e:
                    logger.error(f"Failed to update incident status in Redis: {e}")

            self._memory_incidents[incident_id] = incident
            return dict(incident)

alert_engine = AlertEngine()
