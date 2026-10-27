"""
Unit Tests for System A Trust Core Cryptographic Components (Phase 15-E)
Verifies:
- Canonicalizer: Deterministic key ordering, null formatting (__NULL__), 4-decimal float/Decimal formatting, ISO-8601 timestamps, nested structures.
- Hasher: SHA-256 digest computation (64-character hex).
- CryptoSigner: SECP256k1 key generation, PEM loading, ECDSA-SHA256 signing, signature verification,
  and robust rejection of tampered digests, corrupted signatures, and malformed inputs.
"""

import sys
import os
import pytest
from datetime import datetime, timezone
from decimal import Decimal

root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
if root_dir not in sys.path:
    sys.path.insert(0, root_dir)

from system_a_trust_core.app.core.canonicalizer import Canonicalizer
from system_a_trust_core.app.core.hasher import Hasher
from system_a_trust_core.app.core.crypto_signer import CryptoSigner

# =============================================================================
# 1. CANONICALIZER TESTS
# =============================================================================

def test_canonicalizer_deterministic_rules():
    """Verifies that lexicographical sorting, 4-decimal floats, nulls, and stripping format deterministically."""
    payload = {
        "status": "ACTIVE ",
        "amount": 250.5,
        "notes": None,
        "account_id": "ACC1023"
    }
    canon_str = Canonicalizer.canonicalize(payload)
    expected = "account_id=ACC1023|amount=250.5000|notes=__NULL__|status=ACTIVE"
    assert canon_str == expected

def test_canonicalizer_decimal_and_datetime_formatting():
    """Verifies that Decimals format to 4 decimals and datetimes format to ISO-8601."""
    dt = datetime(2026, 10, 24, 12, 0, 0, tzinfo=timezone.utc)
    payload = {
        "timestamp": dt,
        "balance": Decimal("1500.2")
    }
    canon_str = Canonicalizer.canonicalize(payload)
    assert "balance=1500.2000" in canon_str
    assert "timestamp=2026-10-24T12:00:00+00:00" in canon_str

def test_canonicalizer_key_order_independence():
    """Verifies that dict insertion order does not affect the canonical output."""
    p1 = {"c": 3, "a": 1, "b": 2}
    p2 = {"a": 1, "b": 2, "c": 3}
    p3 = {"b": 2, "c": 3, "a": 1}
    assert Canonicalizer.canonicalize(p1) == Canonicalizer.canonicalize(p2) == Canonicalizer.canonicalize(p3)

def test_canonicalizer_empty_and_nested_payloads():
    """Verifies that empty dicts return empty string and nested dicts are sorted."""
    assert Canonicalizer.canonicalize({}) == ""
    nested = {
        "user": {"id": "U1", "role": "admin"},
        "action": "LOGIN"
    }
    res = Canonicalizer.canonicalize(nested)
    assert res == "action=LOGIN|user={id=U1|role=admin}"


# =============================================================================
# 2. HASHER TESTS
# =============================================================================

def test_hasher_sha256_output():
    """Verifies SHA-256 hash format and consistency."""
    input_str = "account_id=ACC1023|amount=250.5000"
    digest = Hasher.hash_sha256(input_str)
    assert len(digest) == 64
    assert isinstance(digest, str)
    # Hexadecimal format validation
    int(digest, 16)

def test_hasher_sensitivity_to_alteration():
    """Verifies that changing even 1 bit changes the resulting SHA-256 digest completely."""
    d1 = Hasher.hash_sha256("balance=100.0000")
    d2 = Hasher.hash_sha256("balance=100.0001")
    assert d1 != d2

def test_hasher_rejects_none():
    """Verifies Hasher raises ValueError on None input."""
    with pytest.raises(ValueError):
        Hasher.hash_sha256(None)


# =============================================================================
# 3. CRYPTO SIGNER TESTS (SECP256k1 ECDSA)
# =============================================================================

def test_crypto_signer_key_pair_generation_and_serialization():
    """Verifies SECP256k1 key generation and PEM loading."""
    priv_pem, pub_pem = CryptoSigner.generate_key_pair()
    assert b"BEGIN PRIVATE KEY" in priv_pem
    assert b"BEGIN PUBLIC KEY" in pub_pem

    priv_key = CryptoSigner.load_private_key(priv_pem)
    pub_key = CryptoSigner.load_public_key(pub_pem)
    assert priv_key is not None
    assert pub_key is not None

def test_crypto_signer_sign_and_verify_valid_signature():
    """Verifies that valid ECDSA signature over a SHA-256 digest verifies True."""
    priv_pem, pub_pem = CryptoSigner.generate_key_pair()
    priv_key = CryptoSigner.load_private_key(priv_pem)
    pub_key = CryptoSigner.load_public_key(pub_pem)

    digest = Hasher.hash_sha256("test_canonical_payload")
    sig_hex = CryptoSigner.sign_digest(priv_key, digest)

    assert isinstance(sig_hex, str)
    assert len(sig_hex) > 60

    # Verify signature
    assert CryptoSigner.verify_signature(pub_key, sig_hex, digest) is True

def test_crypto_signer_rejects_altered_digest():
    """Verifies that if the digest is tampered with, signature verification returns False."""
    priv_pem, pub_pem = CryptoSigner.generate_key_pair()
    priv_key = CryptoSigner.load_private_key(priv_pem)
    pub_key = CryptoSigner.load_public_key(pub_pem)

    orig_digest = Hasher.hash_sha256("balance=100.0000")
    altered_digest = Hasher.hash_sha256("balance=9999.0000") # Tampered!

    sig_hex = CryptoSigner.sign_digest(priv_key, orig_digest)

    # Verification must fail on altered digest
    assert CryptoSigner.verify_signature(pub_key, sig_hex, altered_digest) is False

def test_crypto_signer_rejects_corrupted_signature():
    """Verifies that a corrupted or altered signature returns False."""
    priv_pem, pub_pem = CryptoSigner.generate_key_pair()
    priv_key = CryptoSigner.load_private_key(priv_pem)
    pub_key = CryptoSigner.load_public_key(pub_pem)

    digest = Hasher.hash_sha256("test_data")
    sig_hex = CryptoSigner.sign_digest(priv_key, digest)

    # Corrupt last 4 bytes of signature
    corrupted_sig = sig_hex[:-8] + "00000000"
    assert CryptoSigner.verify_signature(pub_key, corrupted_sig, digest) is False

def test_crypto_signer_rejects_wrong_public_key():
    """Verifies that a signature generated by Key A fails verification with Key B."""
    priv_pem_a, pub_pem_a = CryptoSigner.generate_key_pair()
    priv_pem_b, pub_pem_b = CryptoSigner.generate_key_pair()

    priv_a = CryptoSigner.load_private_key(priv_pem_a)
    pub_b = CryptoSigner.load_public_key(pub_pem_b)

    digest = Hasher.hash_sha256("test_transfer_event")
    sig_a = CryptoSigner.sign_digest(priv_a, digest)

    # Key B must reject Key A's signature
    assert CryptoSigner.verify_signature(pub_b, sig_a, digest) is False

def test_crypto_signer_handles_malformed_input_gracefully():
    """Verifies that empty or non-hex input strings return False without unhandled crash."""
    _, pub_pem = CryptoSigner.generate_key_pair()
    pub_key = CryptoSigner.load_public_key(pub_pem)

    assert CryptoSigner.verify_signature(pub_key, "", "a" * 64) is False
    assert CryptoSigner.verify_signature(pub_key, "invalid_non_hex", "a" * 64) is False
    assert CryptoSigner.verify_signature(pub_key, "aabb", "invalid_digest_hex") is False
    assert CryptoSigner.verify_signature(pub_key, None, None) is False

def test_crypto_signer_file_persistence(tmp_path):
    """Verifies key pair disk saving and reloading."""
    priv_path = str(tmp_path / "test_priv.pem")
    pub_path = str(tmp_path / "test_pub.pem")

    priv1, pub1 = CryptoSigner.get_or_create_key_pair(priv_path, pub_path)
    assert os.path.exists(priv_path)
    assert os.path.exists(pub_path)

    # Calling again should load the existing keys
    priv2, pub2 = CryptoSigner.get_or_create_key_pair(priv_path, pub_path)
    assert priv1 == priv2
    assert pub1 == pub2

def test_canonicalizer_prevents_delimiter_injection():
    """
    Verifies that payloads designed to exploit delimiters ('|' and '=') cannot
    collapse into identical canonical strings or hashes (collision resistance).
    """
    payload_injected = {"a": "1|b=2"}
    payload_normal = {"a": "1", "b": "2"}

    can_injected = Canonicalizer.canonicalize(payload_injected)
    can_normal = Canonicalizer.canonicalize(payload_normal)

    assert can_injected != can_normal
    assert Hasher.hash_sha256(can_injected) != Hasher.hash_sha256(can_normal)
    assert can_injected == "a=1\\|b\\=2"
    assert can_normal == "a=1|b=2"

def test_recursive_privacy_scrubbing():
    """
    Verifies that recursive_scrub_sensitive_data strips prohibited financial/PII fields
    from nested mappings and sequences.
    """
    from system_a_trust_core.app.services.fabric_adapter import recursive_scrub_sensitive_data

    payload = {
        "transaction_id": "TX-999",
        "hash": "a" * 64,
        "details": {
            "balance": "50000.00",
            "pan": "4111222233334444",
            "pin": "1234",
            "recipient": {
                "name": "Jane Doe",
                "ssn": "000-11-2222",
                "account_number": "ACC-999"
            }
        },
        "records": [
            {"amount": "100.00", "status": "CONFIRMED"},
            {"cvv": "999", "password": "supersecret"}
        ]
    }

    scrubbed = recursive_scrub_sensitive_data(payload)

    assert scrubbed["transaction_id"] == "TX-999"
    assert scrubbed["hash"] == "a" * 64
    assert "balance" not in scrubbed["details"]
    assert "pan" not in scrubbed["details"]
    assert "pin" not in scrubbed["details"]
    assert "ssn" not in scrubbed["details"]["recipient"]
    assert "account_number" not in scrubbed["details"]["recipient"]
    assert scrubbed["records"][0] == {"status": "CONFIRMED"}
    assert scrubbed["records"][1] == {}

