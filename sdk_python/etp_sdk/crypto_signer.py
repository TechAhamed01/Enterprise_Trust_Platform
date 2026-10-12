from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature

class CryptoSigner:
    @staticmethod
    def generate_key_pair():
        """Generates a SECP256k1 ECC key pair."""
        private_key = ec.generate_private_key(ec.SECP256K1())
        public_key = private_key.public_key()
        
        # Serialize for storage/transport
        pem_priv = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        
        pem_pub = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        
        return pem_priv, pem_pub
        
    @staticmethod
    def load_private_key(pem_data: bytes):
        return serialization.load_pem_private_key(pem_data, password=None)
        
    @staticmethod
    def load_public_key(pem_data: bytes):
        return serialization.load_pem_public_key(pem_data)

    @staticmethod
    def sign_digest(private_key, digest_hex: str) -> str:
        """Signs a 64-character hex digest using ECDSA with SECP256k1."""
        digest_bytes = bytes.fromhex(digest_hex)
        signature = private_key.sign(digest_bytes, ec.ECDSA(hashes.SHA256()))
        return signature.hex()
        
    @staticmethod
    def verify_signature(public_key, sig_hex: str, digest_hex: str) -> bool:
        """Verifies an ECDSA signature for a given hex digest."""
        sig_bytes = bytes.fromhex(sig_hex)
        digest_bytes = bytes.fromhex(digest_hex)
        try:
            public_key.verify(sig_bytes, digest_bytes, ec.ECDSA(hashes.SHA256()))
            return True
        except InvalidSignature:
            return False
