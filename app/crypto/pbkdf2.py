"""
PBKDF2 Key Derivation Utility
Used to derive an encryption key from a user's password/passphrase,
for encrypting the user's private key before storage.
"""

import os
import base64
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


ITERATIONS = 600_000
KEY_LENGTH = 32  # 256 bits


def derive_key(password: str, salt: bytes) -> bytes:
    """
    Derive a 256-bit key from a password using PBKDF2-HMAC-SHA256.

    Args:
        password: User's plaintext password
        salt: 16-byte random salt

    Returns:
        32-byte derived key
    """
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_LENGTH,
        salt=salt,
        iterations=ITERATIONS,
    )
    return kdf.derive(password.encode('utf-8'))


def encrypt_private_key(private_key_bytes: bytes, password: str) -> tuple:
    """
    Encrypt a private key blob using a password-derived AES-256-GCM key.

    Args:
        private_key_bytes: Raw private key material
        password: User's password

    Returns:
        (salt_b64, nonce_b64, encrypted_key_b64) — all base64-encoded strings
    """
    salt = os.urandom(16)
    key = derive_key(password, salt)
    nonce = os.urandom(12)
    aesgcm = AESGCM(key)
    encrypted = aesgcm.encrypt(nonce, private_key_bytes, None)

    return (
        base64.b64encode(salt).decode(),
        base64.b64encode(nonce).decode(),
        base64.b64encode(encrypted).decode()
    )


def decrypt_private_key(salt_b64: str, nonce_b64: str,
                        encrypted_key_b64: str, password: str) -> bytes:
    """
    Decrypt a private key blob using a password-derived AES-256-GCM key.

    Args:
        salt_b64: Base64-encoded salt
        nonce_b64: Base64-encoded nonce
        encrypted_key_b64: Base64-encoded encrypted private key
        password: User's password

    Returns:
        Decrypted private key bytes
    """
    salt = base64.b64decode(salt_b64)
    nonce = base64.b64decode(nonce_b64)
    encrypted = base64.b64decode(encrypted_key_b64)
    key = derive_key(password, salt)
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, encrypted, None)
