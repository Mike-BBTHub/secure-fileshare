from datetime import datetime
from flask_login import UserMixin
from . import db


class User(UserMixin, db.Model):
    __tablename__ = 'users'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    signing_key_enc = db.Column(db.Text, nullable=False)
    verify_key_b64 = db.Column(db.Text, nullable=False)
    ecdh_private_enc = db.Column(db.Text, nullable=False)
    ecdh_public_b64 = db.Column(db.Text, nullable=False)
    zkp_private_enc = db.Column(db.Text, nullable=False)
    zkp_public_hex = db.Column(db.Text, nullable=False)
    pbkdf2_salt = db.Column(db.Text, nullable=False)
    pbkdf2_nonce_sign = db.Column(db.Text, nullable=False)
    pbkdf2_nonce_ecdh = db.Column(db.Text, nullable=False)
    pbkdf2_nonce_zkp = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    files = db.relationship('File', backref='owner', lazy=True,
                            foreign_keys='File.owner_id')
    audit_logs = db.relationship('AuditLog', backref='user', lazy=True)


class File(db.Model):
    __tablename__ = 'files'
    id = db.Column(db.Integer, primary_key=True)
    owner_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    filename = db.Column(db.String(255), nullable=False)
    original_filename = db.Column(db.String(255), nullable=False)
    ciphertext_b64 = db.Column(db.Text, nullable=False)
    nonce_b64 = db.Column(db.Text, nullable=False)
    auth_tag_b64 = db.Column(db.Text, nullable=False)
    file_hash_b64 = db.Column(db.Text, nullable=False)
    signature_b64 = db.Column(db.Text, nullable=False)
    sender_verify_key_b64 = db.Column(db.Text, nullable=False)
    ecdh_ephemeral_pub_b64 = db.Column(db.Text, nullable=False)
    file_size = db.Column(db.Integer, nullable=False)
    owner_encrypted_sk = db.Column(db.Text, nullable=True)
    uploaded_at = db.Column(db.DateTime, default=datetime.utcnow)
    access_controls = db.relationship('AccessControl', backref='file', lazy=True)
    audit_logs = db.relationship('AuditLog', backref='file', lazy=True)


class AccessControl(db.Model):
    __tablename__ = 'access_control'
    id = db.Column(db.Integer, primary_key=True)
    file_id = db.Column(db.Integer, db.ForeignKey('files.id'), nullable=False)
    grantee_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    permission = db.Column(db.String(10), nullable=False, default='READ')
    granted_at = db.Column(db.DateTime, default=datetime.utcnow)
    granted_by = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    encrypted_sk = db.Column(db.Text, nullable=True)
    grantee_eph_pub_b64 = db.Column(db.Text, nullable=True)
    grantee = db.relationship('User', foreign_keys=[grantee_id])
    granter = db.relationship('User', foreign_keys=[granted_by])


class AuditLog(db.Model):
    __tablename__ = 'audit_log'
    log_id = db.Column(db.Integer, primary_key=True)
    event_type = db.Column(db.String(20), nullable=False)
    file_id = db.Column(db.Integer, db.ForeignKey('files.id'), nullable=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    prev_hash = db.Column(db.String(64), nullable=False)
    entry_hash = db.Column(db.String(64), nullable=False)
