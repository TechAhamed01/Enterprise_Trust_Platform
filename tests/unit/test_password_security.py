import pytest
import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../../system_b_fintech")))
from app.utils.password_security import PasswordSecurity

def test_hash_password_format():
    # Use 10000 iterations for fast unit test of format structure
    hashed = PasswordSecurity.hash_password("SuperSecret123!", iterations=10000)
    parts = hashed.split(":")
    assert len(parts) == 6
    assert parts[0] == "v1"
    assert parts[1] == "pbkdf2"
    assert parts[2] == "sha256"
    assert parts[3] == "10000"
    assert len(parts[4]) == 32  # 16 bytes hex salt
    assert len(parts[5]) == 64  # 32 bytes hex SHA-256 digest

def test_password_verification_success():
    hashed = PasswordSecurity.hash_password("ValidPassword987!", iterations=10000)
    assert PasswordSecurity.verify_password("ValidPassword987!", hashed) is True

def test_password_verification_failure_wrong_password():
    hashed = PasswordSecurity.hash_password("CorrectPassword1!", iterations=10000)
    assert PasswordSecurity.verify_password("WrongPassword!", hashed) is False

def test_salt_uniqueness_for_identical_passwords():
    h1 = PasswordSecurity.hash_password("SamePassword123!", iterations=10000)
    h2 = PasswordSecurity.hash_password("SamePassword123!", iterations=10000)
    assert h1 != h2, "Salts must be unique per password hash"
    salt1 = h1.split(":")[4]
    salt2 = h2.split(":")[4]
    assert salt1 != salt2

def test_empty_password_handling():
    with pytest.raises(ValueError):
        PasswordSecurity.hash_password("")
    
    assert PasswordSecurity.verify_password("", "some_hash") is False
    assert PasswordSecurity.verify_password("password", None) is False
    assert PasswordSecurity.verify_password("password", "") is False

def test_legacy_placeholder_hash_rejected():
    # The existing database contains 'hash' as placeholder
    assert PasswordSecurity.verify_password("password", "hash") is False
    assert PasswordSecurity.verify_password("hash", "hash") is False

def test_malformed_hashes_rejected():
    assert PasswordSecurity.verify_password("password", "v1:invalid:hash") is False
    assert PasswordSecurity.verify_password("password", "v2:pbkdf2:sha256:1000:salt:hash") is False
    assert PasswordSecurity.verify_password("password", "v1:pbkdf2:sha256:not_a_number:salt:hash") is False

def test_needs_rehash():
    # Outdated iteration count
    old_hash = PasswordSecurity.hash_password("OldPassword123!", iterations=100000)
    assert PasswordSecurity.needs_rehash(old_hash) is True
    
    # Legacy placeholder
    assert PasswordSecurity.needs_rehash("hash") is True
    assert PasswordSecurity.needs_rehash(None) is True
