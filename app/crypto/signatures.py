"""
Ed25519 Digital Signature Module
Signs file content hashes and verifies signatures using PyNaCl.
"""

import hashlib
import nacl.signing
import nacl.exceptions


def generate_signing_keypair():
    """
    Generate a fresh Ed25519 signing key pair.

    Returns:
        (signing_key_bytes, verify_key_bytes) both as 32-byte raw bytes
    """
    signing_key = nacl.signing.SigningKey.generate()
    verify_key = signing_key.verify_key
    return bytes(signing_key), bytes(verify_key)


def sign_file(plaintext: bytes, signing_key_bytes: bytes) -> tuple:
    """
    Hash file content and sign with Ed25519 private key.

    Args:
        plaintext: Raw file bytes
        signing_key_bytes: 32-byte Ed25519 signing key

    Returns:
        (signature, file_hash) — 64-byte signature and 32-byte SHA-256 hash
    """
    signing_key = nacl.signing.SigningKey(signing_key_bytes)
    file_hash = hashlib.sha256(plaintext).digest()
    signed = signing_key.sign(file_hash)
    return signed.signature, file_hash


def verify_signature(file_hash: bytes, signature: bytes, verify_key_bytes: bytes) -> bool:
    """
    Verify an Ed25519 signature against a file hash.

    Args:
        file_hash: 32-byte SHA-256 hash of the file
        signature: 64-byte Ed25519 signature
        verify_key_bytes: 32-byte Ed25519 verify key

    Returns:
        True if valid, False if invalid
    """
    try:
        verify_key = nacl.signing.VerifyKey(verify_key_bytes)
        verify_key.verify(file_hash, signature)
        return True
    except nacl.exceptions.BadSignatureError:
        return False
