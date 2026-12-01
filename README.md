# tamperlog: a tamper-evident field-level audit log

*Staffinghigh · Stage 1 · Core Engineering*

`tamperlog` is a reusable Python library for recording **who changed which field, from what, to what, when and why** on any record: workers, assignments, pay rates, timesheets, invoices. It can also **prove that this history was not altered afterwards**, even by someone with direct database access.

* **Field-level diffs.** Handles nested objects, lists matched by position or by identity (`assignments[assignment_id=A-2].pay_rate`), type-strict comparison, ignore rules and PII redaction.
* **Hash-chain verification.** Each record has its own HMAC-SHA256 chain. A Merkle-rooted checkpoint chain sits over all the record chains and catches deleted tails and deleted records.
* **Ready for production load.** Optimistic concurrency, atomic batch writes, incremental and sharded verification. Designed and measured for 10× the expected load (see [`docs/CAPACITY.md`](docs/CAPACITY.md)).
* **Standard library only** (Python ≥ 3.10). `pytest` is needed only for the tests.

📐 Design note: [`docs/DESIGN.md`](docs/DESIGN.md) · 📊 Capacity estimate: [`docs/CAPACITY.md`](docs/CAPACITY.md) · ✅ Test report: [`docs/test-report.png`](docs/test-report.png)

---

## Setup

```bash
git clone <repo-url> staffinghigh-audit-log && cd staffinghigh-audit-log
python -m venv .venv && source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e ".[dev]"                                    # library + pytest, pytest-cov, pytest-html
```

## Run

```bash
pytest                                                     # 157 tests, about 1 s
pytest --cov=tamperlog --cov-report=term-missing           # with coverage (≈96%)
pytest --html=reports/test-report.html --self-contained-html   # HTML test report

python examples/payroll_integration.py                     # end-to-end demo, including a tamper attempt
python benchmarks/bench.py --entries 40000                 # numbers used in CAPACITY.md
```

## Usage

```python
from decimal import Decimal
from tamperlog import AuditLog, DiffOptions, Keyring, SQLiteStore

audit = AuditLog(
    SQLiteStore("audit.db", durable=True),
    Keyring.single("2026-12", load_secret("AUDIT_HMAC_KEY")),      # from KMS / secrets manager
    redaction_key=load_secret("AUDIT_REDACTION_KEY"),            # separate key, see "PII" below
    diff_options={
        "worker": DiffOptions(
            ignore=["updated_at"],
            redact=["ssn", "bank.account_number", "**.pan"],
            list_keys={"assignments": "assignment_id"},
        ),
    },
)

# In the same unit of work as the business write:
audit.record_change("worker", "W-1001", before, after,
                    actor="payroll:vikram", context={"reason": "ticket #4471", "request_id": rid})

audit.history("worker", "W-1001")          # entries, oldest first
audit.reconstruct("worker", "W-1001", at_seq=2)   # the record as it was at version 2
audit.record_many([...])                   # bulk/payroll run: one atomic transaction

cp = audit.create_checkpoint()             # run every ~5 min, then send cp.hash off-site
report = audit.verify_all()                # or verify_since(trusted_cp), verify_all(shard=(i, n))
if not report.ok:
    for issue in report.issues:
        print(issue)                       # e.g. [HASH_MISMATCH] worker:W-1001#3: content does not match its seal
```

An entry looks like this. Every field except `hash` is sealed by the HMAC:

```json
{"stream_id": "worker:W-1001", "seq": 3, "action": "update", "actor": "system:payroll-run",
 "recorded_at": "2026-12-01T06:48:36.820412+00:00", "context": {"reason": "annual uplift 5%"},
 "changes": [{"path": ["assignments", {"assignment_id": "A-1"}, "pay_rate"], "op": "change",
              "old": {"$t": "decimal", "v": "450.00"}, "new": {"$t": "decimal", "v": "472.50"}}],
 "key_id": "2026-12", "prev_hash": "9c1e…", "hash": "4be0…"}
```

### Command line

Keys come from the environment, never from arguments:

```bash
export TAMPERLOG_KEYS="2026-12:<hex>,2026-06:<hex>"  TAMPERLOG_ACTIVE_KEY=2026-12
tamperlog verify --db audit.db            # exit 0 = intact, 1 = tampering found, 2 = error
tamperlog verify --db audit.db --json --shard 3/8
tamperlog history --db audit.db worker W-1001
tamperlog checkpoint --db audit.db
```

## What verification detects

| Attack on the stored history | Detected as |
|---|---|
| Edit a value, actor, timestamp, reason… | `HASH_MISMATCH` (exactly the edited entry) |
| Edit and re-hash with plain SHA-256 (no key) | `HASH_MISMATCH` + `BROKEN_LINK` |
| Delete / insert / reorder entries | `SEQUENCE_GAP`, `BROKEN_LINK`, `INDEX_MISMATCH` |
| Copy an entry from another record | `STREAM_MISMATCH` |
| Forge an entry with a guessed key, or downgrade to unkeyed | `HASH_MISMATCH` / `UNKNOWN_KEY` |
| Delete the latest entries, or a whole record | `TRUNCATED` / `MISSING_STREAM` (needs a checkpoint) |
| Re-seal an entry with a **stolen key** | `CHECKPOINT_MISMATCH` (if it was covered by an anchored checkpoint) |
| Tamper with a checkpoint | `CHECKPOINT_INVALID` |

Every row above has a test in `tests/test_tamper.py`, run against both storage backends.

## Operating notes

* **Keys.** Keep the HMAC key out of the database, in a KMS or secrets manager. Rotate it by adding a new key id and keeping old ones in the `Keyring`. `Keyring.unkeyed()` (plain SHA-256) is for development only, because anyone with write access can recompute an unkeyed chain.
* **Anchor checkpoints.** Ship `checkpoint.hash` / `merkle_root` somewhere the database administrators cannot change: a WORM bucket, a separate cloud account, or a daily compliance email. This is what limits the damage from a stolen key.
* **PII.** Redacted fields store only `HMAC(redaction_key, value)`. Auditors with the key can test a candidate value (`audit.fingerprint("123-45-6789")`). Destroying the redaction key crypto-shreds those values for erasure requests without breaking chain verification.
* **Schedule.** Run `verify_since(last_trusted_checkpoint)` nightly and a sharded `verify_all` weekly (see CAPACITY.md).
* **Same transaction.** Write the audit entry in the same unit of work as the business change, so a change is never saved without its audit entry. Use `record_many` for bulk jobs.

## Project layout

```
src/tamperlog/
  canonical.py  deterministic type-tagged JSON (the bytes that get hashed)
  diff.py       field-level diff, ignore/redact patterns, keyed lists, apply_changes
  crypto.py     Keyring (HMAC + rotation), genesis hash, Merkle root
  entry.py      AuditEntry / Checkpoint + sealing
  store.py      AuditStore protocol, InMemoryStore, SQLiteStore (WAL, CAS on (stream, seq))
  verify.py     verify_stream / verify_checkpoints / verify_since / verify_store
  log.py        AuditLog facade
  cli.py        `tamperlog verify | history | checkpoint`
examples/payroll_integration.py   worker repository that audits every write, then gets tampered with
benchmarks/bench.py               throughput / size benchmark
tests/                            157 tests: canonical, diff, log, tamper scenarios, concurrency, CLI
docs/                             DESIGN.md, CAPACITY.md, test-report.png
```
