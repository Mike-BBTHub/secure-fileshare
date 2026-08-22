"""
Flask Application Factory
"""

from flask import Flask, redirect, url_for
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, current_user
from flask_wtf.csrf import CSRFProtect

db = SQLAlchemy()
login_manager = LoginManager()
csrf = CSRFProtect()

def csrf_exempt(view):
    return csrf.exempt(view)


def create_app():
    app = Flask(__name__)
    app.config.from_object('config.Config')

    # Init extensions
    db.init_app(app)
    login_manager.init_app(app)
    csrf.init_app(app)

    login_manager.login_view = 'auth.login'
    login_manager.login_message = 'Please log in to access this page.'

    # Register blueprints
    from .routes.auth import auth_bp, limiter
    limiter.init_app(app)
    from .routes.files import files_bp
    from .routes.audit import audit_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(files_bp)
    app.register_blueprint(audit_bp)

    # Root redirect
    @app.route('/')
    def index():
        if current_user.is_authenticated:
            return redirect(url_for('files.dashboard'))
        return redirect(url_for('auth.login'))

    # Create tables and genesis audit log entry
    with app.app_context():
        db.create_all()
        _create_genesis_log()

    return app


def _create_genesis_log():
    """Create the genesis audit log entry if it does not exist."""
    from .models import AuditLog
    from .crypto.audit_log import GENESIS_PREV_HASH, compute_entry_hash
    from datetime import datetime

    if AuditLog.query.count() == 0:
        ts = datetime.utcnow()
        entry_hash = compute_entry_hash(
            0, 'GENESIS', 'N/A', 0, str(ts), GENESIS_PREV_HASH
        )
        genesis = AuditLog(
            log_id=0,
            event_type='GENESIS',
            file_id=None,
            user_id=0,
            timestamp=ts,
            prev_hash=GENESIS_PREV_HASH,
            entry_hash=entry_hash
        )
        db.session.add(genesis)
        db.session.commit()
