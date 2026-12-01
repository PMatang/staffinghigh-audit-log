"""Throughput / size benchmark backing docs/CAPACITY.md.

    python benchmarks/bench.py [--entries 20000] [--json results.json]

Uses a realistic worker record (~30 leaf fields, PII redaction, keyed assignment
list) and a typical edit (3 fields changed).
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import platform
import random
import sys
import tempfile
import threading
import time
from decimal import Decimal

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from tamperlog import AuditLog, ChangeRequest, DiffOptions, Keyring, SQLiteStore  # noqa: E402

OPTS = DiffOptions(ignore=["updated_at"], redact=["ssn", "bank.account_number"],
                   list_keys={"assignments": "assignment_id"})
KEYRING = Keyring.single("bench", os.urandom(32))
RKEY = os.urandom(32)


def make_worker(i: int) -> dict:
    return {
        "worker_id": f"W-{i}", "first_name": "Asha", "last_name": f"Rao{i}", "email": f"w{i}@example.com",
        "phone": "+91-98765-43210", "ssn": f"{i:09d}", "dob": "1990-04-12", "status": "active",
        "address": {"line1": "12 MG Road", "city": "Pune", "state": "MH", "pin": "411001"},
        "bank": {"account_number": f"{i:012d}", "ifsc": "HDFC0001234", "holder": "Asha Rao"},
        "tax": {"pan": "ABCDE1234F", "regime": "new", "pf_opt_in": True},
        "assignments": [{"assignment_id": f"A-{i}-{k}", "client": f"Client {k}", "pay_rate": Decimal("450.00"),
                         "bill_rate": Decimal("610.00"), "shift": "day", "start": "2026-01-05"} for k in range(3)],
        "updated_at": "2026-12-01T00:00:00Z",
    }


def edit(w: dict, n: int) -> dict:
    w2 = copy.deepcopy(w)
    w2["address"]["city"] = random.choice(["Mumbai", "Pune", "Delhi", "Chennai"]) + str(n)
    w2["assignments"][n % 3]["pay_rate"] += Decimal("5.00")
    w2["phone"] = f"+91-90000-{n:05d}"
    w2["updated_at"] = f"t{n}"
    return w2


def timed(fn):
    t = time.perf_counter()
    out = fn()
    return out, time.perf_counter() - t


def bench(n: int) -> dict:
    tmp = tempfile.mkdtemp()
    res: dict = {"entries": n, "python": platform.python_version(), "machine": platform.machine(),
                 "cpus": os.cpu_count()}
    records = 2000
    workers = [make_worker(i) for i in range(records)]
    edits = [(i % records, edit(workers[i % records], i)) for i in range(n)]

    # 1. pure CPU: diff + seal (no I/O)
    mem_log = AuditLog(SQLiteStore(":memory:"), KEYRING, redaction_key=RKEY, diff_options={"worker": OPTS})
    sample = edits[:5000]

    def cpu():
        for idx, new in sample:
            ch = mem_log.compute_changes("worker", workers[idx], new)
            mem_log._seal(f"worker:W-{idx}", 2, "0" * 64, "2026-12-01T00:00:00+00:00",
                          ChangeRequest("worker", idx, workers[idx], new, "bench"), "update", ch)
    _, t = timed(cpu)
    res["cpu_diff_seal_per_sec"] = round(len(sample) / t)

    # 2. single-entry transactions, 1 thread (fsync-light: synchronous=NORMAL)
    path = os.path.join(tmp, "single.db")
    log = AuditLog(SQLiteStore(path), KEYRING, redaction_key=RKEY, diff_options={"worker": OPTS})
    log.record_many([ChangeRequest("worker", i, None, w, "seed") for i, w in enumerate(workers)])
    k = min(n, 10000)

    def single():
        for idx, new in edits[:k]:
            log.record_change("worker", idx, workers[idx], new, actor="bench")
    _, t = timed(single)
    res["sqlite_single_tx_per_sec_1_thread"] = round(k / t)

    # 3. single-entry transactions, 8 threads (contention on the SQLite write lock)
    path8 = os.path.join(tmp, "threads.db")
    log8 = AuditLog(SQLiteStore(path8), KEYRING, redaction_key=RKEY, diff_options={"worker": OPTS},
                    max_retries=100)

    def threaded():
        chunks = [edits[i::8][: k // 8] for i in range(8)]
        ts = [threading.Thread(target=lambda c=c: [log8.record_change("worker", idx, workers[idx], new,
                                                                      actor="bench") for idx, new in c])
              for c in chunks]
        [x.start() for x in ts]
        [x.join() for x in ts]
    _, t = timed(threaded)
    res["sqlite_single_tx_per_sec_8_threads"] = round(log8.store.count() / t)

    # 4. batched (payroll run / bulk import): 500 entries per transaction
    pathb = os.path.join(tmp, "batch.db")
    logb = AuditLog(SQLiteStore(pathb), KEYRING, redaction_key=RKEY, diff_options={"worker": OPTS})
    reqs = [ChangeRequest("worker", idx, workers[idx], new, "payroll") for idx, new in edits]

    def batched():
        for s in range(0, len(reqs), 500):
            logb.record_many(reqs[s:s + 500])
    _, t = timed(batched)
    res["sqlite_batch500_per_sec"] = round(n / t)

    # 5. size on disk
    logb.store._conn().execute("PRAGMA wal_checkpoint(TRUNCATE)")
    total_payload = logb.store._conn().execute("SELECT SUM(LENGTH(payload)), COUNT(*) FROM audit_entries").fetchone()
    res["avg_payload_bytes"] = round(total_payload[0] / total_payload[1])
    res["db_bytes_per_entry"] = round(os.path.getsize(pathb) / total_payload[1])

    # 6. checkpoint over `records` changed streams
    cp, t = timed(logb.create_checkpoint)
    res["checkpoint_streams"] = len(cp.heads)
    res["checkpoint_ms"] = round(t * 1000, 1)

    # 7. full verification (all chains + checkpoints)
    report, t = timed(logb.verify_all)
    assert report.ok, str(report)
    res["verify_entries_per_sec_1_core"] = round(report.entries_checked / t)

    # 8. incremental verification of 5,000 new writes after a trusted checkpoint
    more = [ChangeRequest("worker", idx, workers[idx], edit(workers[idx], n + j), "payroll")
            for j, (idx, _) in enumerate(edits[:5000])]
    for s in range(0, len(more), 500):
        logb.record_many(more[s:s + 500])
    logb.create_checkpoint()
    inc, t = timed(lambda: logb.verify_since(cp))
    assert inc.ok, str(inc)
    res["verify_since_5000_new_entries_s"] = round(t, 3)
    res["verify_since_entries_rechecked"] = inc.entries_checked

    # 9. cold-archive compression (zlib -6 over 1,000-entry blocks)
    import zlib
    payloads = [r[0] for r in logb.store._conn().execute("SELECT payload FROM audit_entries LIMIT 20000")]
    raw = comp = 0
    for s in range(0, len(payloads), 1000):
        block = "\n".join(payloads[s:s + 1000]).encode()
        raw, comp = raw + len(block), comp + len(zlib.compress(block, 6))
    res["archive_compression_ratio"] = round(raw / comp, 1)
    return res


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--entries", type=int, default=20000)
    ap.add_argument("--json")
    args = ap.parse_args()
    random.seed(7)
    result = bench(args.entries)
    width = max(map(len, result))
    for key, value in result.items():
        print(f"{key:<{width}}  {value}")
    if args.json:
        with open(args.json, "w") as fh:
            json.dump(result, fh, indent=2)
