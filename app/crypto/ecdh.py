"""
ECDH Key Exchange + HKDF Key Derivation Module
Uses X25519 for key exchange and HKDF-SHA256 for session key derivation.
"""

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization


def generate_ephemeral_keypair():
    """
    Generate a fresh X25519 ephemeral key pair for one file transfer session.

    Returns:
        (private_key, public_key_bytes) — private key object, public key as 32 raw bytes
    """
    private_key = X25519PrivateKey.generate()
    public_key_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )
    return private_key, public_key_bytes


def derive_session_key(private_key, peer_public_key_bytes: bytes) -> bytes:
    """
    Perform ECDH exchange and derive a 256-bit AES session key via HKDF-SHA256.

    Args:
        private_key: X25519PrivateKey object (our ephemeral private key)
        peer_public_key_bytes: 32-byte raw public key from the other party

    Returns:
        32-byte AES session key
    """
    peer_public_key = X25519PublicKey.from_public_bytes(peer_public_key_bytes)
    shared_secret = private_key.exchange(peer_public_key)

    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"secure-fileshare-session-key"
    )
    session_key = hkdf.derive(shared_secret)
    return session_key


def load_private_key_from_bytes(raw_bytes: bytes) -> X25519PrivateKey:
    """Load an X25519 private key from 32 raw bytes."""
    return X25519PrivateKey.from_private_bytes(raw_bytes)


def get_private_key_bytes(private_key) -> bytes:
    """Serialise an X25519PrivateKey to 32 raw bytes for storage."""
    return private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption()
    )
