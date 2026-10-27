"""
Unit Tests for Configuration Documentation (.env.example)
Verifies that .env.example exists, is fully documented, contains all required
system configuration keys, and contains zero real secrets or private keys.
"""

import os
import re
import pytest

def get_env_example_path() -> str:
    root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
    return os.path.join(root_dir, ".env.example")

def test_env_example_exists_and_readable():
    env_path = get_env_example_path()
    assert os.path.exists(env_path), f".env.example file not found at {env_path}"
    assert os.path.isfile(env_path), f".env.example is not a file"
    assert os.path.getsize(env_path) > 200, f".env.example is unexpectedly small or empty"

def test_env_example_contains_all_required_configuration_keys():
    env_path = get_env_example_path()
    with open(env_path, "r", encoding="utf-8") as f:
        content = f.read()

    required_keys = [
        # 1. Environment & Guard
        "APP_ENV",
        # 2. PostgreSQL Relational Database
        "DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASS",
        # 3. Session Security
        "ETP_SESSION_TIMEOUT_SECONDS",
        # 4. Synthetic Demo Personas
        "ETP_DEMO_ADMIN_PASSWORD", "ETP_DEMO_OPS_PASSWORD",
        "ETP_DEMO_COMPLIANCE_PASSWORD", "ETP_DEMO_CUSTOMER_PASSWORD",
        # 5. Hyperledger Fabric & Offline Bypass
        "ETP_FABRIC_OFFLINE", "FABRIC_TEST_NETWORK_PATH",
        "FABRIC_CHANNEL", "FABRIC_CHAINCODE", "FABRIC_ORDERER",
        "FABRIC_ORDERER_HOSTNAME", "FABRIC_PEER", "FABRIC_ORG_MSP",
        # 6. Redis Performance Cache
        "REDIS_HOST", "REDIS_PORT",
        # 7. System A Gateway Service
        "SYSTEM_A_GATEWAY_URL", "SYSTEM_A_PORT"
    ]

    found_keys = set()
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" in line:
            key = line.split("=", 1)[0].strip()
            found_keys.add(key)

    missing_keys = [k for k in required_keys if k not in found_keys]
    assert len(missing_keys) == 0, f"Missing required configuration keys in .env.example: {missing_keys}"

def test_env_example_contains_no_real_secrets_or_private_keys():
    env_path = get_env_example_path()
    with open(env_path, "r", encoding="utf-8") as f:
        content = f.read()

    forbidden_patterns = [
        ("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
        ("AWS_KEY", re.compile(r"AKIA[0-9A-Z]{16}")),
        ("JWT_BEARER", re.compile(r"Bearer\s+[A-Za-z0-9\-\._~\+\/]+=*")),
        ("PROD_DATABASE_URL", re.compile(r"postgres(?:ql)?://[^\s]*prod[^\s]*", re.I)),
    ]

    for name, pattern in forbidden_patterns:
        match = pattern.search(content)
        assert match is None, f"Forbidden secret or credential pattern '{name}' detected in .env.example: {match.group(0)}"
