"""
SECP256k1 ECDSA Cryptographic Signer & Verifier (System A Trust Core)
Manages ECC key pairs and ECDSA-SHA256 digital signatures over 256-bit digests:
- Uses SECP256k1 elliptic curve.
- PKCS8 PEM encoding for private keys; SubjectPublicKeyInfo PEM for public keys.
- Signs 64-character hex digests using ec.ECDSA(hashes.SHA256()).
- Validates signatures and rejects altered payloads, invalid signatures, or malformed inputs.
"""

import os
from typing import Tuple, Optional
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature

class CryptoSigner:
    """
    SECP256k1 Elliptic Curve Digital Signature Algorithm (ECDSA) Engine.
    """

    @staticmethod
    def generate_key_pair() -> Tuple[bytes, bytes]:
        """
        Generates a new SECP256k1 ECC private/public key pair.
        Returns (pem_private_bytes, pem_public_bytes).
        """
        private_key = ec.generate_private_key(ec.SECP256K1())
        public_key = private_key.public_key()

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
        """Loads a PEM-encoded private key."""
        if not pem_data:
            raise ValueError("Private key PEM data cannot be empty.")
        return serialization.load_pem_private_key(pem_data, password=None)

    @staticmethod
    def load_public_key(pem_data: bytes):
        """Loads a PEM-encoded public key."""
        if not pem_data:
            raise ValueError("Public key PEM data cannot be empty.")
        return serialization.load_pem_public_key(pem_data)

    @staticmethod
    def sign_digest(private_key, digest_hex: str) -> str:
        """
        Signs a 64-character hexadecimal SHA-256 digest using SECP256k1 ECDSA.
        Returns the hex-encoded DER signature.
        """
        if not digest_hex or len(digest_hex) != 64:
            raise ValueError(f"Expected 64-character hex digest, got {len(digest_hex) if digest_hex else 0} chars.")
        digest_bytes = bytes.fromhex(digest_hex)
        signature = private_key.sign(digest_bytes, ec.ECDSA(hashes.SHA256()))
        return signature.hex()

    @staticmethod
    def verify_signature(public_key, sig_hex: str, digest_hex: str) -> bool:
        """
        Verifies a DER hex-encoded ECDSA signature against the provided hex digest.
        Returns True if valid, False if invalid or altered, rejecting malformed input safely.
        """
        if not sig_hex or not digest_hex:
            return False
        try:
            sig_bytes = bytes.fromhex(sig_hex)
            digest_bytes = bytes.fromhex(digest_hex)
            public_key.verify(sig_bytes, digest_bytes, ec.ECDSA(hashes.SHA256()))
            return True
        except (InvalidSignature, ValueError, TypeError):
            return False

    @staticmethod
    def save_key_pair(priv_pem: bytes, pub_pem: bytes, priv_path: str, pub_path: str):
        """Saves PEM keys to disk with restrictive file permissions."""
        os.makedirs(os.path.dirname(os.path.abspath(priv_path)), exist_ok=True)
        os.makedirs(os.path.dirname(os.path.abspath(pub_path)), exist_ok=True)

        with open(priv_path, "wb") as f:
            f.write(priv_pem)
        try:
            os.chmod(priv_path, 0o600)
        except OSError:
            pass

        with open(pub_path, "wb") as f:
            f.write(pub_pem)
        try:
            os.chmod(pub_path, 0o644)
        except OSError:
            pass

    @staticmethod
    def load_key_pair_from_files(priv_path: str, pub_path: str) -> Tuple[bytes, bytes]:
        """Loads PEM keys from disk."""
        with open(priv_path, "rb") as f:
            priv_pem = f.read()
        with open(pub_path, "rb") as f:
            pub_pem = f.read()
        return priv_pem, pub_pem

    @staticmethod
    def get_or_create_key_pair(priv_path: str, pub_path: str) -> Tuple[bytes, bytes]:
        """Loads existing keys from files or generates and persists a new pair."""
        if os.path.exists(priv_path) and os.path.exists(pub_path) and os.path.getsize(priv_path) > 0:
            return CryptoSigner.load_key_pair_from_files(priv_path, pub_path)

        priv_pem, pub_pem = CryptoSigner.generate_key_pair()
        CryptoSigner.save_key_pair(priv_pem, pub_pem, priv_path, pub_path)
        return priv_pem, pub_pem
