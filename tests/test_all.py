"""
Unit Tests for all cryptographic modules.
Run with:  pytest tests/ -v --cov=app/crypto
"""

import pytest
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


# ── AES-256-GCM TESTS ─────────────────────────────────────────────────────────

from app.crypto.aes import encrypt_file, decrypt_file
from cryptography.exceptions import InvalidTag

class TestAES:
    def test_encrypt_decrypt_roundtrip(self):
        key = os.urandom(32)
        plaintext = b"Hello, SecureShare! This is a test file."
        nonce, ciphertext, tag = encrypt_file(plaintext, key)
        recovered = decrypt_file(ciphertext, nonce, tag, key)
        assert recovered == plaintext

    def test_ciphertext_differs_from_plaintext(self):
        key = os.urandom(32)
        plaintext = b"sensitive data"
        nonce, ciphertext, tag = encrypt_file(plaintext, key)
        assert ciphertext != plaintext

    def test_tampered_ciphertext_raises(self):
        key = os.urandom(32)
        nonce, ciphertext, tag = encrypt_file(b"test data", key)
        tampered = bytearray(ciphertext)
        tampered[0] ^= 0xFF
        with pytest.raises(Exception):
            decrypt_file(bytes(tampered), nonce, tag, key)

    def test_tampered_nonce_raises(self):
        key = os.urandom(32)
        nonce, ciphertext, tag = encrypt_file(b"test data", key)
        bad_nonce = os.urandom(12)
        with pytest.raises(Exception):
            decrypt_file(ciphertext, bad_nonce, tag, key)

    def test_tampered_tag_raises(self):
        key = os.urandom(32)
        nonce, ciphertext, tag = encrypt_file(b"test data", key)
        bad_tag = os.urandom(16)
        with pytest.raises(Exception):
            decrypt_file(ciphertext, nonce, bad_tag, key)

    def test_unique_nonces(self):
        key = os.urandom(32)
        nonces = set()
        for _ in range(50):
            nonce, _, _ = encrypt_file(b"same plaintext", key)
            nonces.add(nonce)
        assert len(nonces) == 50  # All nonces must be unique

    def test_wrong_key_raises(self):
        key1 = os.urandom(32)
        key2 = os.urandom(32)
        nonce, ciphertext, tag = encrypt_file(b"secret", key1)
        with pytest.raises(Exception):
            decrypt_file(ciphertext, nonce, tag, key2)

    def test_invalid_key_length_raises(self):
        with pytest.raises(ValueError):
            encrypt_file(b"data", os.urandom(16))  # 16 bytes not 32


# ── ECDH TESTS ────────────────────────────────────────────────────────────────

from app.crypto.ecdh import (generate_ephemeral_keypair, derive_session_key,
                               get_private_key_bytes, load_private_key_from_bytes)

class TestECDH:
    def test_key_agreement_commutativity(self):
        priv_a, pub_bytes_a = generate_ephemeral_keypair()
        priv_b, pub_bytes_b = generate_ephemeral_keypair()
        key_a = derive_session_key(priv_a, pub_bytes_b)
        key_b = derive_session_key(priv_b, pub_bytes_a)
        assert key_a == key_b

    def test_session_key_length(self):
        priv_a, pub_bytes_a = generate_ephemeral_keypair()
        priv_b, pub_bytes_b = generate_ephemeral_keypair()
        key = derive_session_key(priv_a, pub_bytes_b)
        assert len(key) == 32

    def test_different_pairs_give_different_keys(self):
        priv_a, pub_bytes_a = generate_ephemeral_keypair()
        priv_b, pub_bytes_b = generate_ephemeral_keypair()
        priv_c, pub_bytes_c = generate_ephemeral_keypair()
        key1 = derive_session_key(priv_a, pub_bytes_b)
        key2 = derive_session_key(priv_a, pub_bytes_c)
        assert key1 != key2

    def test_private_key_serialise_roundtrip(self):
        priv, pub_bytes = generate_ephemeral_keypair()
        priv_bytes = get_private_key_bytes(priv)
        loaded = load_private_key_from_bytes(priv_bytes)
        # Verify the loaded key produces the same shared secret
        priv2, pub_bytes2 = generate_ephemeral_keypair()
        k1 = derive_session_key(priv, pub_bytes2)
        k2 = derive_session_key(loaded, pub_bytes2)
        assert k1 == k2


# ── Ed25519 SIGNATURE TESTS ───────────────────────────────────────────────────

from app.crypto.signatures import generate_signing_keypair, sign_file, verify_signature

class TestSignatures:
    def test_valid_signature_verifies(self):
        signing_key, verify_key = generate_signing_keypair()
        sig, fhash = sign_file(b"file content", signing_key)
        assert verify_signature(fhash, sig, verify_key) is True

    def test_wrong_hash_fails(self):
        signing_key, verify_key = generate_signing_keypair()
        sig, _ = sign_file(b"file content", signing_key)
        import hashlib
        wrong_hash = hashlib.sha256(b"different content").digest()
        assert verify_signature(wrong_hash, sig, verify_key) is False

    def test_wrong_key_fails(self):
        signing_key1, verify_key1 = generate_signing_keypair()
        _, verify_key2 = generate_signing_keypair()
        sig, fhash = sign_file(b"file content", signing_key1)
        assert verify_signature(fhash, sig, verify_key2) is False

    def test_tampered_signature_fails(self):
        signing_key, verify_key = generate_signing_keypair()
        sig, fhash = sign_file(b"file content", signing_key)
        bad_sig = bytearray(sig)
        bad_sig[0] ^= 0xFF
        assert verify_signature(fhash, bytes(bad_sig), verify_key) is False

    def test_signature_length(self):
        signing_key, _ = generate_signing_keypair()
        sig, _ = sign_file(b"test", signing_key)
        assert len(sig) == 64


# ── SCHNORR ZKP TESTS ─────────────────────────────────────────────────────────

from app.crypto.zkp import (generate_keypair, generate_commitment, generate_challenge,
                             compute_response, verify_proof, int_to_hex, hex_to_int)

class TestZKP:
    def test_honest_prover_passes(self):
        x, y = generate_keypair()
        k, R = generate_commitment()
        c = generate_challenge()
        s = compute_response(k, c, x)
        assert verify_proof(R, c, s, y) is True

    def test_wrong_private_key_fails(self):
        x, y = generate_keypair()
        x_wrong, _ = generate_keypair()  # different private key
        k, R = generate_commitment()
        c = generate_challenge()
        s = compute_response(k, c, x_wrong)  # wrong key
        assert verify_proof(R, c, s, y) is False

    def test_soundness_over_many_trials(self):
        """A prover with wrong key should fail each time."""
        x, y = generate_keypair()
        x_wrong, _ = generate_keypair()
        failures = 0
        for _ in range(50):
            k, R = generate_commitment()
            c = generate_challenge()
            s = compute_response(k, c, x_wrong)
            if not verify_proof(R, c, s, y):
                failures += 1
        assert failures == 50

    def test_unique_commitments(self):
        x, y = generate_keypair()
        commitments = set()
        for _ in range(50):
            k, R = generate_commitment()
            commitments.add(R)
        assert len(commitments) == 50

    def test_replay_fails_with_new_challenge(self):
        x, y = generate_keypair()
        k, R = generate_commitment()
        c1 = generate_challenge()
        s = compute_response(k, c1, x)
        c2 = generate_challenge()  # new challenge
        # Old s computed for c1 should fail with c2
        assert verify_proof(R, c2, s, y) is False

    def test_hex_serialisation_roundtrip(self):
        x, y = generate_keypair()
        assert hex_to_int(int_to_hex(x)) == x
        assert hex_to_int(int_to_hex(y)) == y


# ── AUDIT LOG TESTS ───────────────────────────────────────────────────────────

from app.crypto.audit_log import compute_entry_hash, verify_chain, GENESIS_PREV_HASH
from datetime import datetime

class FakeLog:
    def __init__(self, log_id, event_type, file_id, user_id, timestamp, prev_hash, entry_hash):
        self.log_id = log_id
        self.event_type = event_type
        self.file_id = file_id
        self.user_id = user_id
        self.timestamp = timestamp
        self.prev_hash = prev_hash
        self.entry_hash = entry_hash

def build_chain(n=20):
    entries = []
    prev_hash = GENESIS_PREV_HASH
    for i in range(1, n + 1):
        ts = datetime.utcnow()
        eh = compute_entry_hash(i, 'UPLOAD', i, 1, str(ts), prev_hash)
        entries.append(FakeLog(i, 'UPLOAD', i, 1, ts, prev_hash, eh))
        prev_hash = eh
    return entries

class TestAuditLog:
    def test_valid_chain_passes(self):
        entries = build_chain(20)
        valid, idx = verify_chain(entries)
        assert valid is True
        assert idx is None

    def test_tampered_entry_detected(self):
        entries = build_chain(20)
        entries[10].event_type = 'FORGED'  # tamper
        valid, idx = verify_chain(entries)
        assert valid is False
        assert idx == 10

    def test_first_entry_tamper_detected(self):
        entries = build_chain(10)
        entries[0].event_type = 'HACKED'
        valid, idx = verify_chain(entries)
        assert valid is False
        assert idx == 0

    def test_empty_chain_passes(self):
        valid, idx = verify_chain([])
        assert valid is True
        assert idx is None
