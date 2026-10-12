import hashlib

class Hasher:
    @staticmethod
    def hash_sha256(canonical_string: str) -> str:
        """Returns the 64-character hexadecimal SHA-256 digest of the UTF-8 encoded canonical string."""
        return hashlib.sha256(canonical_string.encode('utf-8')).hexdigest()
