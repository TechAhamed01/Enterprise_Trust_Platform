import sys
import os
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from sdk_python.etp_sdk.crypto_signer import CryptoSigner
from sdk_python.etp_sdk.hasher import Hasher

def test_ecdsa_signing_and_verification():
    # 1. Generate keys
    pem_priv, pem_pub = CryptoSigner.generate_key_pair()
    priv_key = CryptoSigner.load_private_key(pem_priv)
    pub_key = CryptoSigner.load_public_key(pem_pub)
    
    # 2. Hash some data
    digest = Hasher.hash_sha256("test_canonical_string")
    
    # 3. Sign
    signature = CryptoSigner.sign_digest(priv_key, digest)
    assert len(signature) > 0
    
    # 4. Verify valid signature
    is_valid = CryptoSigner.verify_signature(pub_key, signature, digest)
    assert is_valid is True
    print(f"\nSignature validated successfully: {signature[:16]}...")

def test_ecdsa_tampered_digest_fails():
    pem_priv, pem_pub = CryptoSigner.generate_key_pair()
    priv_key = CryptoSigner.load_private_key(pem_priv)
    pub_key = CryptoSigner.load_public_key(pem_pub)
    
    digest = Hasher.hash_sha256("original_string")
    tampered_digest = Hasher.hash_sha256("tampered_string")
    
    signature = CryptoSigner.sign_digest(priv_key, digest)
    
    # Verify with tampered digest
    is_valid = CryptoSigner.verify_signature(pub_key, signature, tampered_digest)
    assert is_valid is False

def test_ecdsa_altered_key_fails():
    pem_priv, pem_pub = CryptoSigner.generate_key_pair()
    priv_key = CryptoSigner.load_private_key(pem_priv)
    
    _, pem_pub_other = CryptoSigner.generate_key_pair()
    wrong_pub_key = CryptoSigner.load_public_key(pem_pub_other)
    
    digest = Hasher.hash_sha256("original_string")
    signature = CryptoSigner.sign_digest(priv_key, digest)
    
    # Verify with wrong public key
    is_valid = CryptoSigner.verify_signature(wrong_pub_key, signature, digest)
    assert is_valid is False

def test_key_persistence_roundtrip(tmp_path):
    priv_file = str(tmp_path / "test_private.pem")
    pub_file = str(tmp_path / "test_public.pem")
    
    # First call: generates and saves keys
    priv_pem, pub_pem = CryptoSigner.get_or_create_key_pair(priv_file, pub_file)
    assert os.path.exists(priv_file)
    assert os.path.exists(pub_file)
    assert len(priv_pem) > 0
    assert len(pub_pem) > 0
    
    # Second call: loads identical existing keys from disk
    priv_pem2, pub_pem2 = CryptoSigner.get_or_create_key_pair(priv_file, pub_file)
    assert priv_pem == priv_pem2
    assert pub_pem == pub_pem2
    
    # Verify loaded keys can sign and verify
    priv_key = CryptoSigner.load_private_key(priv_pem2)
    pub_key = CryptoSigner.load_public_key(pub_pem2)
    digest = Hasher.hash_sha256("persistence_test")
    sig = CryptoSigner.sign_digest(priv_key, digest)
    assert CryptoSigner.verify_signature(pub_key, sig, digest) is True
