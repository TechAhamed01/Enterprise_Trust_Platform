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

    @staticmethod
    def save_key_pair(priv_pem: bytes, pub_pem: bytes, priv_path: str, pub_path: str):
        """Saves PEM-encoded private and public keys to disk with secure permissions."""
        import os
        # Ensure parent directories exist
        os.makedirs(os.path.dirname(os.path.abspath(priv_path)), exist_ok=True)
        os.makedirs(os.path.dirname(os.path.abspath(pub_path)), exist_ok=True)
        
        # Write private key with restrictive permissions (0o600)
        with open(priv_path, 'wb') as f:
            f.write(priv_pem)
        try:
            os.chmod(priv_path, 0o600)
        except OSError:
            pass  # Windows may not support full POSIX permission masks

        # Write public key (0o644)
        with open(pub_path, 'wb') as f:
            f.write(pub_pem)
        try:
            os.chmod(pub_path, 0o644)
        except OSError:
            pass

    @staticmethod
    def load_key_pair_from_files(priv_path: str, pub_path: str):
        """Loads PEM-encoded private and public keys from disk."""
        with open(priv_path, 'rb') as f:
            priv_pem = f.read()
        with open(pub_path, 'rb') as f:
            pub_pem = f.read()
        return priv_pem, pub_pem

    @staticmethod
    def get_or_create_key_pair(priv_path: str, pub_path: str):
        """Loads persistent keys if present; otherwise generates, saves, and returns them."""
        import os
        if os.path.exists(priv_path) and os.path.exists(pub_path) and os.path.getsize(priv_path) > 0:
            return CryptoSigner.load_key_pair_from_files(priv_path, pub_path)
        
        priv_pem, pub_pem = CryptoSigner.generate_key_pair()
        CryptoSigner.save_key_pair(priv_pem, pub_pem, priv_path, pub_path)
        return priv_pem, pub_pem
