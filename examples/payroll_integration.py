"""Example integration: a worker/payroll repository that audits every write.

The pattern is the same for any ORM or service layer: load the current version,
apply the change, save, and hand ``before``/``after`` to ``AuditLog`` in the same
unit of work. Run it::

    python examples/payroll_integration.py
"""

from __future__ import annotations

import copy
import os
import sqlite3
import sys
import tempfile
from decimal import Decimal

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from tamperlog import AuditLog, ChangeRequest, DiffOptions, Keyring, SQLiteStore  # noqa: E402

WORKER_AUDIT = DiffOptions(
    ignore=["updated_at"],                                  # noise, not a business change
    redact=["ssn", "bank.account_number", "bank.ifsc"],     # PII never stored in clear
    list_keys={"assignments": "assignment_id"},             # match list items by identity
)


class WorkerRepository:
    """Toy persistence layer; in production this would be your ORM/DAO."""

    def __init__(self, audit: AuditLog):
        self._rows: dict[str, dict] = {}
        self._audit = audit

    def get(self, worker_id: str) -> dict | None:
        row = self._rows.get(worker_id)
        return copy.deepcopy(row) if row else None

    def save(self, worker: dict, *, actor: str, reason: str) -> None:
        before = self.get(worker["worker_id"])
        after = copy.deepcopy(worker)
        self._rows[worker["worker_id"]] = after
        self._audit.record_change("worker", worker["worker_id"], before, after,
                                  actor=actor, context={"reason": reason})

    def delete(self, worker_id: str, *, actor: str, reason: str) -> None:
        before = self._rows.pop(worker_id)
        self._audit.record_change("worker", worker_id, before, None,
                                  actor=actor, context={"reason": reason})

    def bulk_rate_increase(self, pct: Decimal, *, actor: str) -> int:
        """A payroll-run style bulk update recorded in ONE atomic audit batch."""
        requests = []
        for wid, row in self._rows.items():
            before = copy.deepcopy(row)
            for a in row["assignments"]:
                a["pay_rate"] = (a["pay_rate"] * (1 + pct / 100)).quantize(Decimal("0.01"))
            requests.append(ChangeRequest("worker", wid, before, copy.deepcopy(row), actor,
                                          {"reason": f"annual uplift {pct}%"}))
        return len(self._audit.record_many(requests))


def main() -> None:
    db = os.path.join(tempfile.mkdtemp(), "audit.db")
    audit = AuditLog(
        SQLiteStore(db),
        # In production load these from a secrets manager / KMS, never from code.
        Keyring.single("2026-12", bytes.fromhex("8f" * 32)),
        redaction_key=bytes.fromhex("3c" * 32),
        diff_options={"worker": WORKER_AUDIT},
    )
    repo = WorkerRepository(audit)

    repo.save({
        "worker_id": "W-1001", "name": "Asha Rao", "ssn": "123-45-6789",
        "bank": {"account_number": "000123456789", "ifsc": "HDFC0001234"},
        "address": {"city": "Pune", "pin": "411001"},
        "assignments": [{"assignment_id": "A-1", "client": "Acme", "pay_rate": Decimal("450.00")}],
        "updated_at": "2026-11-30T09:00:00Z",
    }, actor="recruiter:meera", reason="onboarding")

    w = repo.get("W-1001")
    w["address"]["city"] = "Mumbai"
    w["bank"]["account_number"] = "000987654321"
    w["assignments"].append({"assignment_id": "A-2", "client": "Globex", "pay_rate": Decimal("500.00")})
    w["updated_at"] = "2026-12-01T10:00:00Z"
    repo.save(w, actor="payroll:vikram", reason="worker request #4471")

    repo.bulk_rate_increase(Decimal("5"), actor="system:payroll-run-2026-12")
    cp = audit.create_checkpoint(meta={"anchored_to": "compliance mailbox"})

    print("Audit trail for W-1001")
    for entry in audit.history("worker", "W-1001"):
        print(" ", entry.summary(), "| reason:", entry.context.get("reason"))
        for ch in entry.field_changes():
            print(f"      {ch.path_str:<42} {ch.old!r} -> {ch.new!r}")
    print(f"\nCheckpoint #{cp.seq} merkle_root={cp.merkle_root[:16]}…")
    print("\nVerify (clean):", audit.verify_all())

    # --- simulate a malicious DBA quietly lowering a pay rate in history ---------
    conn = sqlite3.connect(db)
    payload = conn.execute("SELECT payload FROM audit_entries WHERE stream_id='worker:W-1001' "
                           "AND seq=3").fetchone()[0]
    conn.execute("UPDATE audit_entries SET payload=? WHERE stream_id='worker:W-1001' AND seq=3",
                 (payload.replace("525.00", "475.00"),))
    conn.commit()
    conn.close()
    print("\nVerify (after tampering):", audit.verify_all())


if __name__ == "__main__":
    main()
