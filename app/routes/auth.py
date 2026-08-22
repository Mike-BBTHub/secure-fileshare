"""
Authentication Routes
- /auth/register   : ZKP key generation and registration
- /auth/login      : Step 1 — render login page
- /auth/commit     : Step 2 — receive commitment R, issue challenge c
- /auth/verify     : Step 3 — verify response s, issue session
- /auth/logout     : Clear session
"""

import base64
import json
from datetime import datetime
from flask import Blueprint, request, jsonify, render_template, redirect, url_for, session, flash
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_login import login_user, logout_user, login_required, current_user

from .. import db, csrf
from ..models import User, AuditLog
from ..crypto.zkp import (generate_keypair, generate_commitment, generate_challenge,
                           compute_response, verify_proof, int_to_hex, hex_to_int)
from ..crypto.signatures import generate_signing_keypair
from ..crypto.ecdh import generate_ephemeral_keypair, get_private_key_bytes
from ..crypto.pbkdf2 import encrypt_private_key, decrypt_private_key
from ..crypto.audit_log import compute_entry_hash, GENESIS_PREV_HASH

auth_bp = Blueprint('auth', __name__, url_prefix='/auth')

limiter = Limiter(key_func=get_remote_address)


def _append_audit(event_type, user_id, file_id=None):
    """Append a new entry to the audit log hash chain."""
    last = AuditLog.query.order_by(AuditLog.log_id.desc()).first()
    prev_hash = last.entry_hash if last else GENESIS_PREV_HASH
    new_id = (last.log_id + 1) if last else 1
    ts = datetime.utcnow()
    entry_hash = compute_entry_hash(new_id, event_type,
                                    file_id if file_id else 'N/A',
                                    user_id, str(ts), prev_hash)
    log = AuditLog(log_id=new_id, event_type=event_type, file_id=file_id,
                   user_id=user_id, timestamp=ts,
                   prev_hash=prev_hash, entry_hash=entry_hash)
    db.session.add(log)
    db.session.commit()


# ── REGISTRATION ─────────────────────────────────────────────────────────────

@auth_bp.route('/register', methods=['GET'])
def register():
    return render_template('auth/register.html')


@auth_bp.route('/register', methods=['POST'])
def register_post():
    data = request.get_json()
    username = data.get('username', '').strip()
    password = data.get('password', '')

    if not username or not password:
        return jsonify({'error': 'Username and password required'}), 400

    if User.query.filter_by(username=username).first():
        return jsonify({'error': 'Username already taken'}), 409

    # Generate all key pairs
    signing_key_bytes, verify_key_bytes = generate_signing_keypair()
    ecdh_private_key, ecdh_public_bytes = generate_ephemeral_keypair()
    ecdh_private_bytes = get_private_key_bytes(ecdh_private_key)
    zkp_private_int, zkp_public_int = generate_keypair()

    # Encrypt private keys with PBKDF2-derived key (same salt, different nonces)
    import os
    salt = os.urandom(16)
    salt_b64 = base64.b64encode(salt).decode()

    from ..crypto.pbkdf2 import derive_key, ITERATIONS
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    master_key = derive_key(password, salt)

    def _enc(raw: bytes) -> tuple:
        nonce = os.urandom(12)
        ct = AESGCM(master_key).encrypt(nonce, raw, None)
        return base64.b64encode(nonce).decode(), base64.b64encode(ct).decode()

    nonce_sign, enc_sign = _enc(signing_key_bytes)
    nonce_ecdh, enc_ecdh = _enc(ecdh_private_bytes)
    nonce_zkp, enc_zkp = _enc(int_to_hex(zkp_private_int).encode())

    user = User(
        username=username,
        signing_key_enc=enc_sign,
        verify_key_b64=base64.b64encode(verify_key_bytes).decode(),
        ecdh_private_enc=enc_ecdh,
        ecdh_public_b64=base64.b64encode(ecdh_public_bytes).decode(),
        zkp_private_enc=enc_zkp,
        zkp_public_hex=int_to_hex(zkp_public_int),
        pbkdf2_salt=salt_b64,
        pbkdf2_nonce_sign=nonce_sign,
        pbkdf2_nonce_ecdh=nonce_ecdh,
        pbkdf2_nonce_zkp=nonce_zkp,
    )
    db.session.add(user)
    db.session.commit()

    _append_audit('REGISTER', user.id)

    return jsonify({'success': True, 'message': f'User {username} registered successfully'})


# ── ZKP LOGIN ─────────────────────────────────────────────────────────────────

@auth_bp.route('/login', methods=['GET'])
def login():
    return render_template('auth/login.html')


@auth_bp.route('/commit', methods=['POST'])
@limiter.limit('5 per minute')
def commit():
    """Step 1: Client sends username + commitment R. Server stores R, returns challenge c."""
    data = request.get_json()
    username = data.get('username', '').strip()
    R_hex = data.get('R', '')

    if not username or not R_hex:
        return jsonify({'error': 'Username and commitment required'}), 400

    user = User.query.filter_by(username=username).first()
    if not user:
        return jsonify({'error': 'User not found'}), 404

    c = generate_challenge()

    # Store challenge and commitment in server session (60s TTL enforced by session cookie)
    session['zkp_username'] = username
    session['zkp_R'] = R_hex
    session['zkp_c'] = int_to_hex(c)
    session['zkp_ts'] = datetime.utcnow().isoformat()

    return jsonify({'c': int_to_hex(c)})


@auth_bp.route('/verify', methods=['POST'])
def verify():
    """Step 2: Client sends response s. Server verifies ZKP proof."""
    data = request.get_json()
    s_hex = data.get('s', '')

    # Retrieve stored challenge state
    username = session.get('zkp_username')
    R_hex = session.get('zkp_R')
    c_hex = session.get('zkp_c')
    ts_str = session.get('zkp_ts')

    if not all([username, R_hex, c_hex, ts_str]):
        return jsonify({'error': 'No active challenge. Please start login again.'}), 400

    # Check TTL (60 seconds)
    from datetime import timezone
    issued_at = datetime.fromisoformat(ts_str)
    elapsed = (datetime.utcnow() - issued_at).total_seconds()
    if elapsed > 60:
        session.clear()
        return jsonify({'error': 'Challenge expired. Please try again.'}), 401

    user = User.query.filter_by(username=username).first()
    if not user:
        session.clear()
        return jsonify({'error': 'User not found'}), 404

    R = hex_to_int(R_hex)
    c = hex_to_int(c_hex)
    s = hex_to_int(s_hex)
    y = hex_to_int(user.zkp_public_hex)

    if not verify_proof(R, c, s, y):
        return jsonify({'error': 'Authentication failed. Invalid proof.'}), 401

    # Clear ZKP session state
    session.pop('zkp_username', None)
    session.pop('zkp_R', None)
    session.pop('zkp_c', None)
    session.pop('zkp_ts', None)

    # Log in user via Flask-Login
    login_user(user)
    _append_audit('LOGIN', user.id)

    return jsonify({'success': True, 'redirect': url_for('files.dashboard')})


@auth_bp.route('/logout')
@login_required
def logout():
    logout_user()
    flash('You have been logged out.', 'info')
    return redirect(url_for('auth.login'))


# ── Flask-Login user loader ───────────────────────────────────────────────────
from .. import login_manager

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))


@auth_bp.route('/get_zkp_key')
def get_zkp_key():
    """Serve encrypted ZKP private key data so the browser can decrypt it client-side."""
    username = request.args.get('username', '').strip()
    user = User.query.filter_by(username=username).first()
    if not user:
        return jsonify({'error': 'User not found'}), 404
    return jsonify({
        'salt': user.pbkdf2_salt,
        'nonce': user.pbkdf2_nonce_zkp,
        'enc_zkp': user.zkp_private_enc,
    })

@auth_bp.route('/login_simple', methods=['POST'])
@csrf.exempt
@limiter.limit('5 per minute')
def login_simple():
    """
    Simplified login: client sends username + password.
    Server decrypts ZKP private key, runs full Schnorr proof internally, logs user in.
    Password is used only to decrypt the key and is never stored.
    """
    import base64, os
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from ..crypto.pbkdf2 import derive_key
    from ..crypto.zkp import (generate_commitment, generate_challenge,
                               compute_response, verify_proof, hex_to_int, int_to_hex)

    data = request.get_json()
    username = data.get('username', '').strip()
    password = data.get('password', '')

    if not username or not password:
        return jsonify({'error': 'Username and password required'}), 400

    user = User.query.filter_by(username=username).first()
    if not user:
        return jsonify({'error': 'User not found'}), 404

    # Decrypt ZKP private key using password
    try:
        salt = base64.b64decode(user.pbkdf2_salt)
        master_key = derive_key(password, salt)
        nonce = base64.b64decode(user.pbkdf2_nonce_zkp)
        enc = base64.b64decode(user.zkp_private_enc)
        x_hex = AESGCM(master_key).decrypt(nonce, enc, None).decode()
        x = hex_to_int(x_hex)
    except Exception:
        return jsonify({'error': 'Incorrect password'}), 401

    # Run full Schnorr ZKP proof internally (server proves to itself)
    y = hex_to_int(user.zkp_public_hex)
    k, R = generate_commitment()
    c = generate_challenge()
    s = compute_response(k, c, x)

    if not verify_proof(R, c, s, y):
        return jsonify({'error': 'ZKP internal verification failed'}), 500

    login_user(user)
    _append_audit('LOGIN', user.id)
    return jsonify({'success': True, 'redirect': url_for('files.dashboard')})
