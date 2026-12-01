# Capacity Estimate: designing for 10× expected load

**Bottom line:** a single SQLite-backed instance handles 10× the expected load with at least 3× headroom on every axis we measured. The tightest one is fsync'd single-entry writes during a burst. The first real limit is SQLite's single writer, at roughly 2–6k writes/s. The design already allows moving past it by sharding on `stream_id`.

### 1. Load assumptions (Staffinghigh to confirm; every figure below scales linearly)
| Driver | Expected (1×) | **Design target (10×)** |
|---|---|---|
| Active workers / client sites | 50,000 / 1,200 | 500,000 / 12,000 |
| Audited writes per day (timesheets ≈ 72%, payroll lines, profiles, rates, invoices) | 100k avg, 180k payroll day | **1.0M avg, 1.8M payroll day** |
| Peak hour (Monday approvals + payroll run ≈ 25% of peak day) | 12.5/s | **125/s sustained** |
| Burst (one minute, 5× peak hour) | 60/s | **600/s** |
| Payroll bulk run, must finish in ≤ 15 min | 50k lines | **500k lines → 556/s** |
| Retention (assumed; confirm with legal) | 8 years | 8 years |

### 2. Measured unit costs (`benchmarks/bench.py`, 2 vCPU VM, Python 3.13, SQLite WAL, ext4)
Realistic worker record (~30 fields, 3 assignments, 2 redacted PII fields), typical edit (3 fields).

| Operation | Throughput |
|---|---|
| Diff + HMAC seal (pure CPU, per core) | 6,960 entries/s (≈ 145 µs) |
| Append, 1 entry/txn, `synchronous=NORMAL`, 1 thread / 8 contending threads | 4,278/s / 2,572/s |
| Append, 1 entry/txn, `durable=True` (fsync every commit) | 1,925/s |
| Append, batched 500/txn (`record_many`) | 6,417/s |
| Full verification (per core) / incremental `verify_since` | 26,627/s / 18,700/s |
| Checkpoint | ≈ 20 µs per changed stream |
| Size: payload / on disk incl. index / archive compression | 718 B / **1,050 B** / 6.0× (zlib) |

### 3. Capacity against the 10× target
| Concern | 10× requirement | Capacity | Headroom |
|---|---|---|---|
| Burst writes (worst case: durable, contended) | 600/s | 1,925/s | **3.2×** |
| Sustained peak hour | 125/s | 2,572/s (contended) | 20× |
| Payroll run, 500k lines | ≤ 15 min | 78 s batched | 11.5× |
| App CPU for diff/seal at burst | 600/s | 0.09 core | negligible; runs in app processes |
| Nightly incremental verify (1.8M peak day) | < 1 h window | 96 s on 1 core | 37× |
| Weekly full verify, 13-month hot set (≈ 400M entries) | < 6 h window | 4.2 h on 1 core → **32 min on 8 shards** (`--shard i/8`) | 11× with 8 shards |
| Checkpoint every 5 min at peak (≤ 37.5k streams) | < 5 min | 0.75 s | 400× |

**Storage at 10×:** 1.0M × 1,050 B ≈ **1.05 GB/day, ≈ 385 GB/year**.
* Hot set (13 months) in the primary store: **≈ 415 GB**.
* Older months move to compressed cold storage (6×): 8-year total ≈ 3.1 TB raw, or **≈ 0.9 TB** with the hot set uncompressed and the rest compressed.
* Checkpoint overhead: at most 1 head (≈ 110 B) per changed stream per checkpoint, which is ≤ 10% of entry volume.

### 4. Design choices that make this scale
* **One chain per record**, not one global chain. Writers to different records never contend, and verification parallelises by stream (`shard=(i, n)`), with no global lock or sequence.
* **Optimistic concurrency** on `UNIQUE(stream_id, seq)` and bounded jittered retry. Hot records are rare: one worker changes a few times a day. Bulk jobs use `record_many`, one transaction per batch.
* **Incremental checkpoints and `verify_since`:** nightly cost is proportional to *new* writes, not total history.
* **Sharded checkpoint verification:** head-map memory is ≈ 200 B per stream. At 10×, ≈ 130M timesheet streams a year is ≈ 26 GB in one process, or ≈ 0.8 GB per process across 32 shards.

### 5. Limits and next steps
1. **SQLite's ceiling is one writer on one host,** about 2–6k/s. Migrate when sustained writes pass ~1,500/s or when several app hosts must write. The path is to implement `AuditStore` on Postgres, partitioned by month on `recorded_at`, with an index on `(stream_id, seq)`. Beyond one database, shard by `crc32(stream_id)` across N databases, each with its own checkpoint chain. This scales linearly because chains never cross streams.
2. Numbers come from a small 2-vCPU VM. Re-run `python benchmarks/bench.py` on production hardware and update section 2.
3. Postgres port: checkpoint watermarks must use commit order, not raw sequence ids (see `store.py`).
