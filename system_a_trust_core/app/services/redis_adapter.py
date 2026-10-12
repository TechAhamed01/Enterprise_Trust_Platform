import redis
import json
import logging
from app.config import settings

logger = logging.getLogger(__name__)

class RedisAdapter:
    def __init__(self):
        try:
            self.client = redis.Redis(
                host=settings.REDIS_HOST,
                port=settings.REDIS_PORT,
                decode_responses=True
            )
            self.ttl = 3600  # 1 hour cache
        except Exception as e:
            logger.error(f"Failed to initialize Redis: {e}")
            self.client = None

    def get_proof(self, transaction_id: str) -> dict:
        if not self.client:
            return None
            
        try:
            data = self.client.get(transaction_id)
            if data:
                logger.info(f"Redis Cache Hit for {transaction_id}")
                return json.loads(data)
            logger.info(f"Redis Cache Miss for {transaction_id}")
            return None
        except Exception as e:
            logger.error(f"Redis GET failed: {e}")
            return None

    def set_proof(self, transaction_id: str, proof_data: dict):
        if not self.client:
            return
            
        try:
            self.client.setex(
                name=transaction_id,
                time=self.ttl,
                value=json.dumps(proof_data)
            )
            logger.info(f"Cached proof {transaction_id} in Redis")
        except Exception as e:
            logger.error(f"Redis SET failed: {e}")

redis_client = RedisAdapter()
