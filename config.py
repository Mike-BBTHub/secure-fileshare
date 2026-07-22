import os

class Config:
    SECRET_KEY = os.environ.get('SECRET_KEY', 'dev-secret-key-change-in-production')
    SQLALCHEMY_DATABASE_URI = 'sqlite:///secure_fileshare.db'
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    MAX_CONTENT_LENGTH = 50 * 1024 * 1024  # 50 MB max upload
    UPLOAD_FOLDER = 'uploads'
    WTF_CSRF_ENABLED = True

    # PBKDF2 parameters
    PBKDF2_ITERATIONS = 600000
    PBKDF2_HASH = 'sha256'
    KEY_LENGTH = 32  # 256 bits

    # JWT
    JWT_EXPIRY_SECONDS = 3600  # 1 hour

    # ZKP challenge TTL (seconds)
    ZKP_CHALLENGE_TTL = 60

    # Rate limiting
    RATELIMIT_DEFAULT = "5 per minute"
