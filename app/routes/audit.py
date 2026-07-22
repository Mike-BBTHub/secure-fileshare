"""
Audit Log Routes
- /audit/        : View audit log (paginated)
- /audit/verify  : Verify hash chain integrity
"""

from flask import Blueprint, render_template, jsonify
from flask_login import login_required, current_user
from ..models import AuditLog
from ..crypto.audit_log import verify_chain

audit_bp = Blueprint('audit', __name__, url_prefix='/audit')


@audit_bp.route('/')
@login_required
def view_log():
    page = 1
    per_page = 20
    logs = AuditLog.query.order_by(AuditLog.log_id.desc()).paginate(
        page=page, per_page=per_page, error_out=False)
    return render_template('audit/log.html', logs=logs)


@audit_bp.route('/verify')
@login_required
def verify():
    """Verify the entire audit log hash chain."""
    entries = AuditLog.query.order_by(AuditLog.log_id.asc()).all()
    is_valid, failed_index = verify_chain(entries)
    return jsonify({
        'chain_valid': is_valid,
        'total_entries': len(entries),
        'failed_at_index': failed_index,
        'message': 'Audit log integrity verified — chain intact.' if is_valid
                   else f'Chain broken at entry index {failed_index}!'
    })
