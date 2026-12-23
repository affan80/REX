"""Negative fixture for rex-no-custom-crypto (hard rule 11).

This file MUST NOT trigger the rule: it uses only vetted, high-level crypto
APIs (SHA-256, HMAC-SHA-256, Fernet). No MD5, SHA-1, or hazmat ciphers.
"""

import hashlib
import hmac

from cryptography.fernet import Fernet


def strong_hash(data: bytes) -> str:
    # Vetted: SHA-256 is a standard hash algorithm.
    return hashlib.sha256(data).hexdigest()


def strong_hmac(key: bytes, msg: bytes) -> bytes:
    # Vetted: HMAC with SHA-256.
    return hmac.new(key, msg, hashlib.sha256).digest()


def encrypt(key: bytes, plaintext: bytes) -> bytes:
    # Vetted: Fernet is a high-level authenticated-encryption API.
    return Fernet(key).encrypt(plaintext)
