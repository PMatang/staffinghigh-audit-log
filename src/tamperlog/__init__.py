"""tamperlog — tamper-evident, field-level audit logging.

Quick start::

    from tamperlog import AuditLog, Keyring, SQLiteStore, DiffOptions

    log = AuditLog(SQLiteStore("audit.db"), Keyring.single("k1", secret_bytes),
                   redaction_key=other_secret_bytes)
    log.configure("worker", DiffOptions(redact=["ssn", "bank.account_number"]))
    log.record_change("worker", 42, before, after, actor="alice", context={"reason": "rate review"})
    assert log.verify_all().ok
"""

from .canonical import Redacted, canonical_json, decode, encode
from .crypto import Keyring, genesis_hash, merkle_root
from .diff import MISSING, DiffOptions, FieldChange, apply_changes, diff, render_path
from .entry import AuditEntry, Checkpoint
from .errors import (CanonicalizationError, ConcurrencyConflict, DiffError, StoreError,
                     TamperlogError, UnknownKeyError, ValidationError)
from .log import AuditLog, ChangeRequest
from .store import AuditStore, InMemoryStore, SQLiteStore
from .verify import Issue, VerificationReport, verify_checkpoints, verify_since, verify_store, verify_stream

__version__ = "1.0.0"

__all__ = [
    "AuditEntry", "AuditLog", "AuditStore", "CanonicalizationError", "ChangeRequest",
    "Checkpoint", "ConcurrencyConflict", "DiffError", "DiffOptions", "FieldChange",
    "InMemoryStore", "Issue", "Keyring", "MISSING", "Redacted", "SQLiteStore", "StoreError",
    "TamperlogError", "UnknownKeyError", "ValidationError", "VerificationReport",
    "apply_changes", "canonical_json", "decode", "diff", "encode", "genesis_hash",
    "merkle_root", "render_path", "verify_checkpoints", "verify_since", "verify_store", "verify_stream",
]
