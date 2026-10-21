import hashlib
import secrets
import logging
from typing import Optional

logger = logging.getLogger(__name__)

class PasswordSecurity:
    """
    PBKDF2-HMAC-SHA256 Password Hashing & Verification Engine.
    Enforces 600,000 iterations and per-password cryptographically random 16-byte salt.
    Format: v1:pbkdf2:sha256:<iterations>:<salt_hex>:<hash_hex>
    """
    VERSION = "v1"
    ALGORITHM = "pbkdf2"
    DIGEST = "sha256"
    DEFAULT_ITERATIONS = 600000
    SALT_BYTES = 16

    @classmethod
    def hash_password(cls, plain_password: str, iterations: int = DEFAULT_ITERATIONS) -> str:
        """
        Hashes a plaintext password using PBKDF2-HMAC-SHA256 with a unique 16-byte random salt.
        Returns a versioned string: v1:pbkdf2:sha256:<iterations>:<salt_hex>:<hash_hex>
        """
        if not plain_password:
            raise ValueError("Password cannot be empty.")
            
        salt = secrets.token_bytes(cls.SALT_BYTES)
        digest = hashlib.pbkdf2_hmac(
            cls.DIGEST,
            plain_password.encode('utf-8'),
            salt,
            iterations
        )
        return f"{cls.VERSION}:{cls.ALGORITHM}:{cls.DIGEST}:{iterations}:{salt.hex()}:{digest.hex()}"

    @classmethod
    def verify_password(cls, plain_password: str, stored_hash: Optional[str]) -> bool:
        """
        Verifies a plaintext password against a stored versioned hash using constant-time comparison.
        Never logs plaintext passwords.
        """
        if not plain_password or not stored_hash:
            return False

        try:
            parts = stored_hash.strip().split(":")
            if len(parts) != 6:
                # Legacy or unmigrated placeholder hash (e.g. 'hash')
                return False

            version, algo, digest_name, iterations_str, salt_hex, expected_hash_hex = parts

            if version != cls.VERSION or algo != cls.ALGORITHM:
                logger.warning(f"Unsupported password hash version '{version}' or algorithm '{algo}'.")
                return False

            iterations = int(iterations_str)
            if iterations < 1000:
                logger.warning("Password hash iterations below minimum threshold.")
                return False

            salt = bytes.fromhex(salt_hex)
            computed_digest = hashlib.pbkdf2_hmac(
                digest_name,
                plain_password.encode('utf-8'),
                salt,
                iterations
            )

            # Constant-time comparison to prevent timing attacks
            return secrets.compare_digest(computed_digest.hex(), expected_hash_hex)
        except Exception as e:
            logger.error(f"Error during password verification: {type(e).__name__}")
            return False

    @classmethod
    def needs_rehash(cls, stored_hash: Optional[str]) -> bool:
        """
        Checks if the stored hash was generated with outdated parameters (e.g., lower iteration count).
        """
        if not stored_hash:
            return True
        try:
            parts = stored_hash.strip().split(":")
            if len(parts) != 6:
                return True
            version, algo, digest_name, iterations_str, _, _ = parts
            return (
                version != cls.VERSION or
                algo != cls.ALGORITHM or
                digest_name != cls.DIGEST or
                int(iterations_str) < cls.DEFAULT_ITERATIONS
            )
        except Exception:
            return True
