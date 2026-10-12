import sys
import os
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from sdk_python.etp_sdk.canonicalizer import Canonicalizer
from sdk_python.etp_sdk.hasher import Hasher

def test_canonicalization_rules():
    payload1 = {
        "table": "accounts",
        "balance": 45000.0,
        "pk": "ACC1023",
        "status": "ACTIVE ",
        "remarks": None
    }
    
    canonical_str = Canonicalizer.canonicalize(payload1)
    expected_str = "balance=45000.0000|pk=ACC1023|remarks=__NULL__|status=ACTIVE|table=accounts"
    
    assert canonical_str == expected_str

def test_hash_consistency_with_reordered_keys():
    # Payload 1
    payload1 = {
        "balance": 45000.0,
        "pk": "ACC1023",
        "table": "accounts",
        "status": "ACTIVE"
    }
    
    # Payload 2 (reordered)
    payload2 = {
        "table": "accounts",
        "status": "ACTIVE",
        "balance": 45000.0,
        "pk": "ACC1023"
    }
    
    can1 = Canonicalizer.canonicalize(payload1)
    can2 = Canonicalizer.canonicalize(payload2)
    
    assert can1 == can2
    
    hash1 = Hasher.hash_sha256(can1)
    hash2 = Hasher.hash_sha256(can2)
    
    assert hash1 == hash2
    assert len(hash1) == 64
    print(f"\nIdentical Hash Output: {hash1}")

def test_hash_changes_with_modified_value():
    payload1 = {"balance": 45000.0, "pk": "ACC1023"}
    payload2 = {"balance": 45000.0001, "pk": "ACC1023"}
    
    can1 = Canonicalizer.canonicalize(payload1)
    can2 = Canonicalizer.canonicalize(payload2)
    
    assert can1 != can2
    assert Hasher.hash_sha256(can1) != Hasher.hash_sha256(can2)
