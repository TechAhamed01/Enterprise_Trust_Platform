try:
    import redis
except ImportError:
    redis = None

import json
import logging
import threading
from typing import Optional, Dict, Any, Set

try:
    from system_a_trust_core.app.config import settings
except ImportError:
    from app.config import settings

logger = logging.getLogger(__name__)

class RedisAdapter:
    def __init__(self):
        self._memory_cache: Dict[str, dict] = {}
        self._revoked_keys: Set[str] = set()
        self._lock = threading.Lock()
        self.ttl = 3600  # 1 hour cache

        if redis is None:
            self.client = None
            return

        try:
            self.client = redis.Redis(
                host=settings.REDIS_HOST,
                port=settings.REDIS_PORT,
                decode_responses=True
            )
        except Exception as e:
            logger.error(f"Failed to initialize Redis: {e}")
            self.client = None

    def _normalize_key(self, key_str: str) -> str:
        """Normalizes PEM public key representation for consistent lookup."""
        return "\n".join(line.strip() for line in key_str.strip().splitlines() if line.strip())

    def claim_proof_slot(self, transaction_id: str) -> bool:
        """
        Atomically claims a slot for a transaction_id to prevent concurrent duplicate submissions.
        Returns True if acquired (first arrival), False if already claimed (replay/concurrent duplicate).
        """
        with self._lock:
            # Check memory cache first
            if transaction_id in self._memory_cache:
                return False

            # Check Redis if connected
            if self.client:
                try:
                    acquired = self.client.set(f"proof_lock:{transaction_id}", "1", nx=True, ex=60)
                    if not acquired:
                        return False
                except Exception as e:
                    logger.warning(f"Redis claim_proof_slot failed: {e}")

            # Reserve slot in memory cache
            self._memory_cache[transaction_id] = {"status": "PENDING"}
            return True

    def release_proof_slot(self, transaction_id: str):
        """Releases a claimed slot if proof submission fails before completion."""
        with self._lock:
            if transaction_id in self._memory_cache and self._memory_cache[transaction_id].get("status") == "PENDING":
                del self._memory_cache[transaction_id]
            if self.client:
                try:
                    self.client.delete(f"proof_lock:{transaction_id}")
                except Exception:
                    pass

    def get_proof(self, transaction_id: str) -> Optional[dict]:
        with self._lock:
            cached = self._memory_cache.get(transaction_id)
            if cached and cached.get("status") != "PENDING":
                return cached

        if not self.client:
            return None

        try:
            data = self.client.get(transaction_id)
            if data:
                parsed = json.loads(data)
                with self._lock:
                    self._memory_cache[transaction_id] = parsed
                logger.info(f"Redis Cache Hit for {transaction_id}")
                return parsed
            logger.info(f"Redis Cache Miss for {transaction_id}")
            return None
        except Exception as e:
            logger.error(f"Redis GET failed: {e}")
            return None

    def set_proof(self, transaction_id: str, proof_data: dict):
        with self._lock:
            self._memory_cache[transaction_id] = proof_data

        if not self.client:
            return

        try:
            self.client.set(
                name=transaction_id,
                value=json.dumps(proof_data),
                ex=self.ttl
            )
            logger.info(f"Cached proof {transaction_id} in Redis")
        except Exception as e:
            logger.error(f"Redis SET failed: {e}")

    def revoke_public_key(self, public_key_pem: str):
        """Registers a public key as revoked."""
        normalized = self._normalize_key(public_key_pem)
        with self._lock:
            self._revoked_keys.add(normalized)

        if self.client:
            try:
                self.client.sadd("etp:revoked_keys", normalized)
            except Exception as e:
                logger.error(f"Redis SADD revoked_keys failed: {e}")

    def is_key_revoked(self, public_key_pem: str) -> bool:
        """Checks if a public key is in the revocation registry."""
        normalized = self._normalize_key(public_key_pem)
        with self._lock:
            if normalized in self._revoked_keys:
                return True

        if self.client:
            try:
                return bool(self.client.sismember("etp:revoked_keys", normalized))
            except Exception as e:
                logger.error(f"Redis SISMEMBER revoked_keys failed: {e}")

        return False

    def clear_cache(self):
        """Resets in-memory cache and revoked keys for test isolation."""
        with self._lock:
            self._memory_cache.clear()
            self._revoked_keys.clear()

redis_client = RedisAdapter()
