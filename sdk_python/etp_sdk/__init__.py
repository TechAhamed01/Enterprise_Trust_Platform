"""
ETP Python SDK (etp_sdk)
Plug-and-play tamper-evident security middleware for enterprise relational databases.
"""

from .adapter import ETPDatabaseProxy, ETPCursorProxy
from .canonicalizer import Canonicalizer
from .hasher import Hasher
from .crypto_signer import CryptoSigner
from .client import SystemAClient

__all__ = [
    "ETPDatabaseProxy",
    "ETPCursorProxy",
    "Canonicalizer",
    "Hasher",
    "CryptoSigner",
    "SystemAClient",
]

__version__ = "1.0.0"

