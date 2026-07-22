"""
Hash-Chain Audit Log Module
Each log entry's hash is computed from its content + the previous entry's hash,
forming a tamper-evident chain.
"""

import hashlib


def compute_entry_hash(log_id: int, event_type: str, file_id,
                       user_id: int, timestamp: str, prev_hash: str) -> str:
    """
    Compute SHA-256 hash for an audit log entry.

    Args:
        log_id: Unique log entry ID
        event_type: e.g. 'UPLOAD', 'DOWNLOAD', 'SHARE', 'REVOKE', 'LOGIN'
        file_id: Associated file ID (or 'N/A' for auth events)
        user_id: ID of the user performing the action
        timestamp: ISO timestamp string
        prev_hash: SHA-256 hash of the immediately preceding log entry

    Returns:
        SHA-256 hex digest string
    """
    payload = f"{log_id}|{event_type}|{file_id}|{user_id}|{timestamp}|{prev_hash}"
    return hashlib.sha256(payload.encode('utf-8')).hexdigest()


# Genesis entry prev_hash — fixed known value for chain initialisation
GENESIS_PREV_HASH = "0" * 64


def verify_chain(log_entries: list) -> tuple:
    """
    Verify integrity of the entire audit log hash chain.

    Args:
        log_entries: List of AuditLog ORM objects, ordered by log_id ASC

    Returns:
        (is_valid: bool, failed_index: int or None)
        failed_index is the position of the first broken link, or None if valid
    """
    for i, entry in enumerate(log_entries):
        expected_hash = compute_entry_hash(
            entry.log_id,
            entry.event_type,
            entry.file_id if entry.file_id else 'N/A',
            entry.user_id,
            str(entry.timestamp),
            entry.prev_hash
        )
        if expected_hash != entry.entry_hash:
            return False, i

    return True, None
