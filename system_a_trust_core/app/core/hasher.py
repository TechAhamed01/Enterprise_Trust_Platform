"""
Cryptographic Hasher (System A Trust Core)
Computes SHA-256 integrity digests over UTF-8 encoded canonical strings.
"""

import hashlib

class Hasher:
    @staticmethod
    def hash_sha256(canonical_string: str) -> str:
        """
        Returns the 64-character lowercase hexadecimal SHA-256 digest
        of the UTF-8 encoded canonical string.
        """
        if canonical_string is None:
            raise ValueError("Cannot compute hash of None.")
        return hashlib.sha256(canonical_string.encode("utf-8")).hexdigest()
