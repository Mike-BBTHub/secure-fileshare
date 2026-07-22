"""
Schnorr Zero-Knowledge Proof Authentication Module
RFC 3526 Group 14 — 2048-bit safe prime
"""

import secrets

# RFC 3526 Group 14 parameters
P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
    16
)
G = 2
Q = (P - 1) // 2


def generate_keypair():
    x = secrets.randbelow(Q - 1) + 1
    y = pow(G, x, P)
    return x, y


def generate_commitment():
    k = secrets.randbelow(Q - 1) + 1
    R = pow(G, k, P)
    return k, R


def generate_challenge():
    return secrets.randbelow(Q - 1) + 1


def compute_response(k: int, c: int, x: int) -> int:
    return (k - c * x) % Q


def verify_proof(R: int, c: int, s: int, y: int) -> bool:
    """
    Verify Schnorr proof.
    Check: g^s * y^c == R (mod p)
    """
    lhs = (pow(G, s, P) * pow(y, c, P)) % P
    return lhs == (R % P)


def int_to_hex(n: int) -> str:
    return hex(n)[2:]


def hex_to_int(h: str) -> int:
    return int(h, 16)
