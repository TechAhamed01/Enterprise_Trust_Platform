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

def test_canonicalizer_system_a_and_sdk_parity():
    """
    Verifies that System A and Python SDK canonicalizers produce identical byte strings
    across diverse payload structures and edge cases.
    """
    from system_a_trust_core.app.core.canonicalizer import Canonicalizer as SystemACanonicalizer
    from sdk_python.etp_sdk.canonicalizer import Canonicalizer as SDKCanonicalizer
    from datetime import datetime, timezone
    from decimal import Decimal

    test_payloads = [
        # 1. Null vs literal string "__NULL__"
        {"val_none": None, "val_str": "__NULL__"},
        # 2. Nested dictionary and list
        {"user": {"id": "U1", "tags": ["admin", "ops"]}, "active": True},
        # 3. Delimiters in keys and values
        {"a|b": "x=y", "c=d": "1|2", "path": "C:\\Windows\\System32"},
        # 4. Decimals and timestamps
        {"balance": Decimal("100.5000"), "created": datetime(2026, 10, 25, 12, 0, tzinfo=timezone.utc)},
        # 5. Empty and single-element payloads
        {},
        {"single": "value"},
    ]

    for p in test_payloads:
        sys_a_out = SystemACanonicalizer.canonicalize(p)
        sdk_out = SDKCanonicalizer.canonicalize(p)
        assert sys_a_out == sdk_out, f"Mismatch for payload {p}: System A={sys_a_out} vs SDK={sdk_out}"

def test_canonicalizer_null_sentinel_collision_resistance():
    """
    Verifies that literal string "__NULL__" cannot collapse into the actual None sentinel.
    """
    from system_a_trust_core.app.core.canonicalizer import Canonicalizer

    p_none = {"field": None}
    p_null_str = {"field": "__NULL__"}
    p_escaped_null = {"field": "\\__NULL__"}

    c_none = Canonicalizer.canonicalize(p_none)
    c_null_str = Canonicalizer.canonicalize(p_null_str)
    c_escaped_null = Canonicalizer.canonicalize(p_escaped_null)

    assert c_none == "field=__NULL__"
    assert c_null_str == "field=\\__NULL__"
    assert c_escaped_null == "field=\\\\__NULL__"

    assert c_none != c_null_str
    assert c_null_str != c_escaped_null
    assert Hasher.hash_sha256(c_none) != Hasher.hash_sha256(c_null_str)

def test_canonicalizer_structural_delimiter_collision_resistance():
    """
    Verifies that strings containing structural characters (',', '{', '}', '[', ']')
    cannot collide with actual nested structures.
    """
    from system_a_trust_core.app.core.canonicalizer import Canonicalizer

    # 1. List with comma string vs two list elements
    p_comma_str = {"items": ["a,b"]}
    p_two_items = {"items": ["a", "b"]}
    assert Canonicalizer.canonicalize(p_comma_str) != Canonicalizer.canonicalize(p_two_items)

    # 2. String containing braces vs nested mapping
    p_brace_str = {"data": "{k=v}"}
    p_nested_map = {"data": {"k": "v"}}
    assert Canonicalizer.canonicalize(p_brace_str) != Canonicalizer.canonicalize(p_nested_map)

    # 3. String containing brackets vs nested list
    p_bracket_str = {"data": "[1,2]"}
    p_nested_list = {"data": ["1", "2"]}
    assert Canonicalizer.canonicalize(p_bracket_str) != Canonicalizer.canonicalize(p_nested_list)

def test_canonicalizer_malformed_input_graceful_handling():
    """
    Verifies that malformed or non-dictionary inputs are handled safely without unhandled crashes.
    """
    from system_a_trust_core.app.core.canonicalizer import Canonicalizer

    assert Canonicalizer.canonicalize(None) == ""
    assert Canonicalizer.canonicalize({}) == ""
    assert Canonicalizer.canonicalize("plain_string") == "plain_string"
    assert Canonicalizer.canonicalize(12345) == "12345"


def test_canonicalizer_representative_edge_cases_and_signing_verification():
    """
    Verifies that System A and Python SDK canonicalizers:
    1. Agree on all representative edge cases (null sentinels, nested lists/mappings,
       pipes, equals, backslashes, escaped strings, Decimals, timestamps).
    2. Maintain collision resistance across distinct supported payloads.
    3. Feed exact canonical bytes into SHA-256 hashing and SECP256k1 ECDSA signing/verification.
    """
    from system_a_trust_core.app.core.canonicalizer import Canonicalizer as SysACanon
    from sdk_python.etp_sdk.canonicalizer import Canonicalizer as SDKCanon
    from system_a_trust_core.app.core.crypto_signer import CryptoSigner as SysASigner
    from sdk_python.etp_sdk.crypto_signer import CryptoSigner as SDKSigner
    from system_a_trust_core.app.core.hasher import Hasher as SysAHasher
    from sdk_python.etp_sdk.hasher import Hasher as SDKHasher
    from decimal import Decimal
    from datetime import datetime, timezone

    representative_payloads = [
        # A. Null sentinels vs strings
        {"type": "sentinels", "a": None, "b": "__NULL__", "c": "\\__NULL__", "d": "\\\\__NULL__"},
        # B. Nested mappings and lists
        {"type": "nested", "mapping": {"k1": "v1", "k2": [1, 2, {"k3": "v3"}]}, "list": [True, False, None]},
        # C. Structural characters in keys and values
        {"pipe|key=val": "x|y=z", "slash\\key": "path\\to\\dir", "braces{}": "brackets[]", "comma,": "a,b,c"},
        # D. Escaped strings and special chars
        {"escaped": "line1\\nline2", "quotes": "\"hello\"", "tabs": "col1\\tcol2"},
        # E. Decimal values and timestamps
        {"balance": Decimal("99999999999.9999"), "zero": Decimal("0.0000"), "ts": datetime(2026, 10, 25, 14, 30, tzinfo=timezone.utc)},
    ]

    canonical_outputs = []

    for payload in representative_payloads:
        sys_a_canon = SysACanon.canonicalize(payload)
        sdk_canon = SDKCanon.canonicalize(payload)

        # 1. Verify exact parity between System A and SDK
        assert sys_a_canon == sdk_canon, f"Parity mismatch on {payload}: SysA='{sys_a_canon}' != SDK='{sdk_canon}'"
        canonical_outputs.append(sys_a_canon)

        # 2. Verify hashing agreement
        sys_a_hash = SysAHasher.hash_sha256(sys_a_canon)
        sdk_hash = SDKHasher.hash_sha256(sdk_canon)
        assert sys_a_hash == sdk_hash
        assert len(sys_a_hash) == 64

        # 3. Verify cross-signer verification
        priv_pem, pub_pem = SDKSigner.generate_key_pair()
        priv_key = SDKSigner.load_private_key(priv_pem)
        pub_key = SysASigner.load_public_key(pub_pem)

        # Sign with SDK
        sig_hex = SDKSigner.sign_digest(priv_key, sdk_hash)
        # Verify with System A
        assert SysASigner.verify_signature(pub_key, sig_hex, sys_a_hash) is True

    # 4. Verify all distinct representative payloads produce distinct canonical outputs (no collisions)
    assert len(canonical_outputs) == len(set(canonical_outputs)), "All representative payloads must produce distinct outputs"
