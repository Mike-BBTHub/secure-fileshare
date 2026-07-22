"""
AES-256-GCM Authenticated Encryption Module
Provides encrypt_file and decrypt_file functions.
"""

import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag


def encrypt_file(plaintext: bytes, key: bytes) -> tuple:
    """
    Encrypt plaintext using AES-256-GCM.

    Args:
        plaintext: Raw file bytes
        key: 32-byte AES key

    Returns:
        (nonce, ciphertext, tag) as bytes
    """
    if len(key) != 32:
        raise ValueError("AES key must be exactly 32 bytes (256 bits)")

    nonce = os.urandom(12)  # 96-bit nonce recommended for GCM
    aesgcm = AESGCM(key)
    # AESGCM.encrypt() returns ciphertext + 16-byte tag appended
    ct_with_tag = aesgcm.encrypt(nonce, plaintext, None)
    ciphertext = ct_with_tag[:-16]
    tag = ct_with_tag[-16:]
    return nonce, ciphertext, tag


def decrypt_file(ciphertext: bytes, nonce: bytes, tag: bytes, key: bytes) -> bytes:
    """
    Decrypt AES-256-GCM ciphertext and verify authentication tag.

    Args:
        ciphertext: Encrypted file bytes
        nonce: 12-byte nonce used during encryption
        tag: 16-byte GCM authentication tag
        key: 32-byte AES key

    Returns:
        Decrypted plaintext bytes

    Raises:
        InvalidTag: If ciphertext or tag has been tampered with
    """
    if len(key) != 32:
        raise ValueError("AES key must be exactly 32 bytes (256 bits)")

    aesgcm = AESGCM(key)
    plaintext = aesgcm.decrypt(nonce, ciphertext + tag, None)
    return plaintext
