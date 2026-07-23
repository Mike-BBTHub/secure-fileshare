# 🔒 SecureShare — Secure End-to-End Encrypted File Sharing System

> **Professional Master's Project — Miva Open University, 2026**
> Babatunde Ojo | School of Computing |
> Master of Information Technology (MIT) (Specialisation: Cybersecurity)

---

## 📋 Overview

SecureShare is a web-based, end-to-end encrypted file sharing system integrating **Zero-Knowledge Proof (ZKP) authentication**, ensuring the server never accesses plaintext file content, user passwords, or private cryptographic keys.

---

## 🔐 Security Features

| Feature | Implementation | Standard |
|---------|---------------|----------|
| File Encryption | AES-256-GCM | NIST FIPS 197 |
| Key Exchange | ECDH X25519 (ephemeral) | RFC 7748 |
| Digital Signatures | Ed25519 | RFC 8032 |
| Authentication | Schnorr Zero-Knowledge Proof | Schnorr (1991) |
| Key Derivation | PBKDF2-HMAC-SHA256 (600,000 iterations) | RFC 8018 |
| Audit Log | SHA-256 Hash-Chain (tamper-evident) | — |
| Access Control | Role-Based (READ / WRITE / ADMIN) | — |

---

## 🏗️ System Architecture

```
CLIENT (Browser)
├── ZKP Proof Generation
├── File Encryption (AES-256-GCM)
└── Ed25519 Signing
        │ HTTPS
FLASK APPLICATION SERVER
├── ZKP Challenge/Response
├── Route & Session Management
└── RBAC Enforcement
        │
CRYPTOGRAPHIC LAYER          DATA LAYER
├── aes.py                   ├── Users (public keys only)
├── ecdh.py                  ├── Files (ciphertext only)
├── signatures.py            ├── AccessControl (RBAC)
├── zkp.py                   └── AuditLog (hash-chain)
└── audit_log.py
```

---

## 📁 Project Structure

```
secure_fileshare/
├── run.py                    ← Start the application
├── config.py                 ← Configuration
├── requirements.txt          ← Dependencies
├── app/
│   ├── __init__.py           ← App factory
│   ├── models.py             ← Database models
│   ├── crypto/
│   │   ├── aes.py            ← AES-256-GCM
│   │   ├── ecdh.py           ← X25519 + HKDF
│   │   ├── signatures.py     ← Ed25519
│   │   ├── zkp.py            ← Schnorr ZKP
│   │   ├── audit_log.py      ← Hash-chain
│   │   └── pbkdf2.py         ← Key derivation
│   ├── routes/
│   │   ├── auth.py           ← Register, Login, Logout
│   │   ├── files.py          ← Upload, Download, Share
│   │   └── audit.py          ← Audit log
│   └── templates/            ← HTML pages
└── tests/
    └── test_all.py           ← 27 unit tests
```

---

## ⚙️ Installation

```bash
# Clone the repository
git clone https://github.com/Mike-BBTHub/secure-fileshare.git
cd secure-fileshare

# Create virtual environment
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Run the application
python run.py
```

Open browser at: **http://127.0.0.1:5000**

---

## 🧪 Running Tests

```bash
pytest tests/ -v --cov=app/crypto --cov-report=term-missing
```

### Results

| Module | Tests | Pass | Coverage |
|--------|-------|------|----------|
| AES-256-GCM | 8 | 8 ✅ | 94% |
| ECDH / HKDF | 4 | 4 ✅ | 100% |
| Ed25519 Signatures | 5 | 5 ✅ | 100% |
| Schnorr ZKP | 6 | 6 ✅ | 100% |
| Hash-Chain Audit | 4 | 4 ✅ | 100% |
| **TOTAL** | **27** | **27 ✅** | **78%** |

---

## 🔒 Security Properties

- **Zero server trust** — server never holds plaintext or credentials
- **Forward secrecy** — ephemeral ECDH per session
- **Cryptographic integrity** — AES-GCM tag + Ed25519 on every file
- **Tamper-evident audit** — SHA-256 hash chain

---

## 👨‍💻 Author

**Babatunde Ojo** | 2025/A/MIT/0126
Miva Open University, Abuja, Nigeria — 2026

---

## 📄 License

MIT License
