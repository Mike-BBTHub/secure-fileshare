"""
File Routes - with cross-user decryption support
"""

import base64
import os
from datetime import datetime
from flask import (Blueprint, request, jsonify, render_template,
                   redirect, url_for, flash, send_file, abort)
from flask_login import login_required, current_user
from io import BytesIO

from .. import db
from ..models import File, AccessControl, AuditLog, User
from ..crypto.aes import encrypt_file, decrypt_file
from ..crypto.ecdh import (generate_ephemeral_keypair, get_private_key_bytes,
                            derive_session_key, load_private_key_from_bytes)
from ..crypto.signatures import sign_file, verify_signature
from ..crypto.pbkdf2 import derive_key
from ..crypto.audit_log import compute_entry_hash, GENESIS_PREV_HASH
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

files_bp = Blueprint('files', __name__, url_prefix='/files')


def _append_audit(event_type, user_id, file_id=None):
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


def _decrypt_user_key(user, password, key_type):
    salt = base64.b64decode(user.pbkdf2_salt)
    master_key = derive_key(password, salt)
    if key_type == 'sign':
        nonce = base64.b64decode(user.pbkdf2_nonce_sign)
        enc = base64.b64decode(user.signing_key_enc)
    elif key_type == 'ecdh':
        nonce = base64.b64decode(user.pbkdf2_nonce_ecdh)
        enc = base64.b64decode(user.ecdh_private_enc)
    else:
        raise ValueError(f"Unknown key type: {key_type}")
    return AESGCM(master_key).decrypt(nonce, enc, None)


def _can_access(file_id, user_id):
    f = File.query.get(file_id)
    if not f:
        return False
    if f.owner_id == user_id:
        return True
    acl = AccessControl.query.filter_by(
        file_id=file_id, grantee_id=user_id).first()
    return acl is not None


@files_bp.route('/')
@files_bp.route('/dashboard')
@login_required
def dashboard():
    owned = File.query.filter_by(owner_id=current_user.id).all()
    acl_entries = AccessControl.query.filter_by(grantee_id=current_user.id).all()
    shared = [File.query.get(a.file_id) for a in acl_entries]
    return render_template('files/dashboard.html', owned=owned, shared=shared)


@files_bp.route('/upload', methods=['GET'])
@login_required
def upload_form():
    return render_template('files/upload.html')


@files_bp.route('/upload', methods=['POST'])
@login_required
def upload():
    if 'file' not in request.files:
        return jsonify({'error': 'No file provided'}), 400
    f = request.files['file']
    password = request.form.get('password', '')
    if not password:
        return jsonify({'error': 'Password required'}), 400
    plaintext = f.read()
    if len(plaintext) == 0:
        return jsonify({'error': 'Empty file'}), 400

    try:
        signing_key_bytes = _decrypt_user_key(current_user, password, 'sign')
    except Exception:
        return jsonify({'error': 'Incorrect password'}), 401

    signature, file_hash = sign_file(plaintext, signing_key_bytes)
    session_key = os.urandom(32)
    nonce, ciphertext, tag = encrypt_file(plaintext, session_key)

    eph_private, eph_pub_bytes = generate_ephemeral_keypair()
    owner_ecdh_pub = base64.b64decode(current_user.ecdh_public_b64)
    derived_key = derive_session_key(eph_private, owner_ecdh_pub)
    sk_nonce = os.urandom(12)
    enc_sk = AESGCM(derived_key).encrypt(sk_nonce, session_key, None)
    owner_enc_sk = base64.b64encode(sk_nonce + enc_sk).decode()

    file_record = File(
        owner_id=current_user.id,
        filename=f.filename,
        original_filename=f.filename,
        ciphertext_b64=base64.b64encode(ciphertext).decode(),
        nonce_b64=base64.b64encode(nonce).decode(),
        auth_tag_b64=base64.b64encode(tag).decode(),
        file_hash_b64=base64.b64encode(file_hash).decode(),
        signature_b64=base64.b64encode(signature).decode(),
        sender_verify_key_b64=current_user.verify_key_b64,
        ecdh_ephemeral_pub_b64=base64.b64encode(eph_pub_bytes).decode(),
        file_size=len(plaintext),
        owner_encrypted_sk=owner_enc_sk,
    )
    db.session.add(file_record)
    db.session.commit()
    _append_audit('UPLOAD', current_user.id, file_record.id)
    return jsonify({'success': True, 'file_id': file_record.id,
                    'message': f'File "{f.filename}" uploaded and encrypted successfully'})


@files_bp.route('/download/<int:file_id>', methods=['GET'])
@login_required
def download_form(file_id):
    if not _can_access(file_id, current_user.id):
        abort(403)
    file_record = File.query.get_or_404(file_id)
    return render_template('files/download.html', file=file_record)


@files_bp.route('/download/<int:file_id>', methods=['POST'])
@login_required
def download(file_id):
    if not _can_access(file_id, current_user.id):
        abort(403)
    file_record = File.query.get_or_404(file_id)
    password = request.form.get('password', '')
    if not password:
        return jsonify({'error': 'Password required'}), 400

    try:
        ecdh_private_bytes = _decrypt_user_key(current_user, password, 'ecdh')
    except Exception:
        return jsonify({'error': 'Incorrect password'}), 401

    ecdh_private = load_private_key_from_bytes(ecdh_private_bytes)

    if file_record.owner_id == current_user.id:
        if not file_record.owner_encrypted_sk:
            return jsonify({'error': 'No session key found. Please re-upload the file.'}), 403
        blob = base64.b64decode(file_record.owner_encrypted_sk)
        sk_nonce, enc_sk = blob[:12], blob[12:]
        eph_pub = base64.b64decode(file_record.ecdh_ephemeral_pub_b64)
        derived_key = derive_session_key(ecdh_private, eph_pub)
    else:
        acl = AccessControl.query.filter_by(
            file_id=file_id, grantee_id=current_user.id).first()
        if not acl or not acl.encrypted_sk:
            return jsonify({'error': 'No decryption key found. Ask owner to re-share the file.'}), 403
        blob = base64.b64decode(acl.encrypted_sk)
        sk_nonce, enc_sk = blob[:12], blob[12:]
        grantee_eph_pub = base64.b64decode(acl.grantee_eph_pub_b64)
        derived_key = derive_session_key(ecdh_private, grantee_eph_pub)

    try:
        session_key = AESGCM(derived_key).decrypt(sk_nonce, enc_sk, None)
    except Exception:
        return jsonify({'error': 'Failed to recover session key'}), 403

    try:
        plaintext = decrypt_file(
            base64.b64decode(file_record.ciphertext_b64),
            base64.b64decode(file_record.nonce_b64),
            base64.b64decode(file_record.auth_tag_b64),
            session_key
        )
    except Exception:
        return jsonify({'error': 'Decryption failed — file may have been tampered with'}), 403

    stored_hash = base64.b64decode(file_record.file_hash_b64)
    signature = base64.b64decode(file_record.signature_b64)
    verify_key_bytes = base64.b64decode(file_record.sender_verify_key_b64)
    if not verify_signature(stored_hash, signature, verify_key_bytes):
        return jsonify({'error': 'Signature verification failed'}), 403

    _append_audit('DOWNLOAD', current_user.id, file_id)
    return send_file(BytesIO(plaintext),
                     download_name=file_record.original_filename,
                     as_attachment=True)


@files_bp.route('/share/<int:file_id>', methods=['GET'])
@login_required
def share_form(file_id):
    file_record = File.query.get_or_404(file_id)
    if file_record.owner_id != current_user.id:
        abort(403)
    acl_entries = AccessControl.query.filter_by(file_id=file_id).all()
    all_users = User.query.filter(User.id != current_user.id).all()
    return render_template('files/share.html', file=file_record,
                           acl=acl_entries, users=all_users)


@files_bp.route('/share/<int:file_id>', methods=['POST'])
@login_required
def share(file_id):
    file_record = File.query.get_or_404(file_id)
    if file_record.owner_id != current_user.id:
        abort(403)

    data = request.get_json()
    grantee_username = data.get('username', '').strip()
    permission = data.get('permission', 'READ').upper()
    owner_password = data.get('password', '')

    if not owner_password:
        return jsonify({'error': 'Your password is required'}), 400

    grantee = User.query.filter_by(username=grantee_username).first()
    if not grantee:
        return jsonify({'error': f'User "{grantee_username}" not found'}), 404

    try:
        ecdh_private_bytes = _decrypt_user_key(current_user, owner_password, 'ecdh')
    except Exception:
        return jsonify({'error': 'Incorrect password'}), 401

    ecdh_private = load_private_key_from_bytes(ecdh_private_bytes)

    if not file_record.owner_encrypted_sk:
        return jsonify({'error': 'File has no session key. Please re-upload.'}), 403

    blob = base64.b64decode(file_record.owner_encrypted_sk)
    sk_nonce, enc_sk = blob[:12], blob[12:]
    eph_pub = base64.b64decode(file_record.ecdh_ephemeral_pub_b64)
    derived_key = derive_session_key(ecdh_private, eph_pub)

    try:
        session_key = AESGCM(derived_key).decrypt(sk_nonce, enc_sk, None)
    except Exception:
        return jsonify({'error': 'Could not recover session key'}), 403

    grantee_ecdh_pub = base64.b64decode(grantee.ecdh_public_b64)
    g_eph_private, g_eph_pub_bytes = generate_ephemeral_keypair()
    g_derived_key = derive_session_key(g_eph_private, grantee_ecdh_pub)
    new_sk_nonce = os.urandom(12)
    new_enc_sk = AESGCM(g_derived_key).encrypt(new_sk_nonce, session_key, None)
    enc_sk_for_grantee = base64.b64encode(new_sk_nonce + new_enc_sk).decode()
    g_eph_pub_b64 = base64.b64encode(g_eph_pub_bytes).decode()

    existing = AccessControl.query.filter_by(
        file_id=file_id, grantee_id=grantee.id).first()
    if existing:
        existing.permission = permission
        existing.encrypted_sk = enc_sk_for_grantee
        existing.grantee_eph_pub_b64 = g_eph_pub_b64
    else:
        acl = AccessControl(
            file_id=file_id, grantee_id=grantee.id,
            permission=permission, granted_by=current_user.id,
            encrypted_sk=enc_sk_for_grantee,
            grantee_eph_pub_b64=g_eph_pub_b64
        )
        db.session.add(acl)

    db.session.commit()
    _append_audit('SHARE', current_user.id, file_id)
    return jsonify({'success': True,
                    'message': f'Access granted to {grantee_username} ({permission})'})


@files_bp.route('/revoke/<int:file_id>', methods=['POST'])
@login_required
def revoke(file_id):
    file_record = File.query.get_or_404(file_id)
    if file_record.owner_id != current_user.id:
        abort(403)
    data = request.get_json()
    grantee_username = data.get('username', '').strip()
    grantee = User.query.filter_by(username=grantee_username).first()
    if not grantee:
        return jsonify({'error': 'User not found'}), 404
    acl = AccessControl.query.filter_by(
        file_id=file_id, grantee_id=grantee.id).first()
    if acl:
        db.session.delete(acl)
        db.session.commit()
        _append_audit('REVOKE', current_user.id, file_id)
        return jsonify({'success': True,
                        'message': f'Access revoked for {grantee_username}'})
    return jsonify({'error': 'No access entry found'}), 404
