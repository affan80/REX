"""Positive fixture for rex-no-custom-crypto (hard rule 11).

This file MUST trigger the rule: it uses MD5 and SHA-1, and imports low-level
hazmat ciphers. All three are forbidden under hard rule 11.
"""

import hashlib
import hmac
from cryptography.hazmat.primitives.ciphers import Cipher


def weak_hash(data: bytes) -> str:
    # Forbidden: MD5 is cryptographically broken.
    return hashlib.md5(data).hexdigest()


def weak_hmac(key: bytes, msg: bytes) -> bytes:
    # Forbidden: HMAC with SHA-1 is deprecated.
    return hmac.new(key, msg, hashlib.sha1).digest()
