# Design Note — `tamperlog`, a tamper-evident field-level audit log

*Staffinghigh · Stage 1 · Core Engineering. Written before implementation; updated only where the build proved a decision wrong (marked **[revised]**).*

## 1. Problem

Staffinghigh edits records that carry legal and financial weight: worker profiles, pay rates, assignments, timesheets, bank details. For every change we must be able to answer **who changed which field, from what, to what, when and why**. We must also **prove that this history has not been altered afterwards**, including by someone with direct database access.

Goals:

* One reusable library. It works for any record type, takes plain dicts and has no ORM dependency.
* Field-level diffs, including nested objects and lists.
* Tamper evidence: changed values, deleted, reordered or inserted entries, cut-off history and deleted records all show up on verification.
* Sensitive values (SSN/PAN/Aadhaar, bank account numbers) are never stored in the clear, yet we can still prove *that* they changed.
* It must handle 10× the expected load (see `CAPACITY.md`).

Non-goals: preventing tampering (this is the job of database permissions and WORM storage), and acting as a general event-sourcing framework.

## 2. Data model

```
AuditEntry (immutable, one per audited write)
├── v             format version (1)
├── stream_id     "<record_type>:<record_id>"      ← one hash chain per record
├── seq           1, 2, 3 … contiguous within a stream
├── entry_id      UUID4 (global identifier for references/exports)
├── recorded_at   UTC ISO-8601, from an injectable clock (informational only)
├── record_type   e.g. "worker", "assignment"  (must not contain ':')
├── record_id     string
├── action        "create" | "update" | "delete"
├── actor         who made the change (user id, service name)
├── context       free-form JSON: request_id, reason, ip, source system …
├── changes       [FieldChange …]
├── key_id        which HMAC key sealed this entry (supports rotation)
├── prev_hash     hash of entry seq-1, or the stream's genesis hash
└── hash          HMAC-SHA256(key[key_id], canonical(all fields above))

FieldChange
├── path   ["address", "city"] | ["skills", 2] | ["rates", {"id": "R-7"}, "amount"]
├── op     "add" | "remove" | "change"
├── old    encoded value (absent for "add")
└── new    encoded value (absent for "remove")

Checkpoint (a second, global chain over the per-record chains)
├── seq, created_at, key_id
├── prev_hash            hash of the previous checkpoint
├── watermark            highest global insertion id the checkpoint covers
├── heads                [[stream_id, seq, hash] …] for streams changed since last checkpoint
├── merkle_root          Merkle root over `heads` (small value to publish externally)
└── hash                 HMAC over all of the above
```

**Storage** (`SQLiteStore`; the store interface is small enough to port to Postgres):

```sql
audit_entries(gid INTEGER PRIMARY KEY AUTOINCREMENT,   -- global insertion order
              stream_id TEXT, seq INTEGER, hash TEXT, recorded_at TEXT, payload TEXT,
              UNIQUE(stream_id, seq))                  -- optimistic-concurrency guard
audit_checkpoints(seq INTEGER PRIMARY KEY, hash TEXT, payload TEXT)
```

Paths are stored as **arrays, not dotted strings**, so a key that itself contains `.` or `[` stays unambiguous. A readable form (`address.city`, `skills[2]`, `rates[id=R-7].amount`) is produced only for display.

## 3. Key algorithms

### 3.1 Canonical encoding
Every hash input goes through `canonical_json`: sorted keys, no whitespace, UTF-8 and `ensure_ascii=False`. Types that JSON lacks are tagged as `{"$t": <type>, "v": <text>}`, which covers `Decimal`, `datetime`, `date`, `time`, `UUID`, `bytes`, `set` and `frozenset`. User keys that start with `$` are escaped to `$$…` so they can never be mistaken for a tag. NaN and ±Infinity are rejected because they have no canonical form. Without this step, two equal entries could hash differently depending on dict order or float formatting.

### 3.2 Field-level diff
`diff(before, after, options)` walks both values recursively:

* **dict vs dict**: takes the union of keys in sorted order and recurses. A missing key gives `add`/`remove`. A key that is present with value `None` is a value, not a missing key.
* **list vs list**: compared by position by default. If `list_keys` names an identity field for that path (e.g. `assignments → "id"`), items are matched by identity instead. Inserting one item in the middle then produces one `add`, not N `change`s. If an identity is duplicated or missing, the list falls back to being compared as a single value (one `change`), which keeps the result correct.
* **leaves / type changes**: two values are equal **only if their canonical encodings are equal**. This is strict about types: `True ≠ 1`, `1 ≠ 1.0`, `Decimal("1.5") ≠ Decimal("1.50")`, `"5" ≠ 5`. When an object becomes a scalar (or the reverse), the result is one `change` at that path.
* **create / delete**: `before=None` gives one `add` per top-level field, and `after=None` gives one `remove` per field, so the full record is captured either way.
* **ignore** patterns (e.g. `updated_at`, `*.etag`) are skipped.
* **redact** patterns (e.g. `ssn`, `bank.account_number`, `rates.*.ssn`): the diff runs on the raw values, then each value at a redacted path (or under it) is replaced by `{"$t":"redacted","fp":HMAC(redaction_key, canonical(value))[:32]}`. An auditor can see that an SSN changed, and can check a candidate value if they hold the key. Without the key, a 9-digit SSN cannot be brute-forced from the log.
* Patterns match path segments. `*` matches exactly one segment, and list indexes and identities match `*`.
* Cycles raise `DiffError`, and recursion depth is capped at 64.

### 3.3 Hash chain
```
genesis(stream) = SHA256("tamperlog/v1/genesis\0" + stream_id)
hash(entry)     = HMAC-SHA256(keyring[key_id], canonical(entry without "hash"))
entry.prev_hash = hash(previous entry in stream) or genesis(stream)
```
* Putting the stream id into the genesis hash, and keeping `stream_id`/`seq` inside the hashed body, means an entry cannot be moved to another record or position without breaking a hash.
* **Why HMAC and not plain SHA-256:** anyone with write access could recompute a plain SHA-256 chain from the edit point onwards and leave no trace. With HMAC, they also need the key, which lives in a secrets manager or KMS, not in the database. Plain SHA-256 is available (`key=None`) for development, and the README warns about it.
* `key_id` in each entry allows key rotation: old entries keep verifying with old keys in the keyring.

### 3.4 Appending under concurrency
`append` = read the stream head → build the entry with `seq = head+1` → insert. The `UNIQUE(stream_id, seq)` constraint makes the insert a compare-and-set: if two writers race, one gets `ConcurrencyConflict`, rebuilds on top of the new head, and retries (bounded, with jitter). Each record has its own chain, so **writers to different records never contend**, which is what lets this scale horizontally.

### 3.5 Verification
`verify_stream` makes one pass over the entries in O(1) memory and reports **every** issue, not just the first:

| Check | Catches |
|---|---|
| recompute HMAC ≠ stored `hash` | edited value / actor / timestamp / any field |
| `prev_hash` ≠ previous entry's stored hash | inserted, deleted or reordered entry; chain rewritten without key |
| `seq` not 1,2,3… | deleted / duplicated / reordered entries |
| body `stream_id` ≠ stream being verified | entry copied from another record |
| unknown `key_id` / unparsable payload | forged or corrupted rows |

Each link is checked against the *stored* hash of the previous entry. One edited row therefore produces exactly one `HASH_MISMATCH` and doesn't flag every later entry, so the report points at the first tampered entry.

### 3.6 Checkpoints (detect deleted tails and deleted records)
A chain alone cannot detect deleting the **last N entries** of a stream, or deleting a **whole stream**: what remains is still a valid chain. Checkpoints close this gap. `create_checkpoint()` collects the head `(stream, seq, hash)` of every stream written since the previous checkpoint's watermark. It puts these heads into a Merkle root, links to the previous checkpoint, and seals it with HMAC. `verify_all()` walks the checkpoint chain, builds the newest known head for every stream, and requires that each stream still exists, reaches at least that `seq`, and has the recorded hash at that `seq`. Checkpoints are incremental, so their cost scales with *changed* streams, not total streams. The `merkle_root`/checkpoint hash is small enough to anchor somewhere the database admin cannot edit, such as a daily compliance email, a WORM bucket or a separate account. This also defends against an attacker who has stolen the key, up to the last external anchor.

### 3.7 Incremental and sharded verification **[revised]**
The capacity work (`CAPACITY.md`) showed that a full re-verification of every chain each night does not scale to 10× load, and that the checkpoint head map can reach tens of GB. Two additions came out of it:

* `verify_since(trusted_checkpoint)` verifies only entries written after a trusted (externally anchored) checkpoint. Each changed stream is verified from its last earlier entry, and every newer checkpoint is checked, so the cost follows new writes.
* `verify_all(shard=(i, n))` partitions streams *and* checkpoint-head checks with `crc32(stream_id) % n`, so N processes split both time and memory.

The recommended schedule is: incremental verification nightly, then a full sharded verification weekly.

## 4. Edge cases (and decisions)

| Case | Behaviour |
|---|---|
| No-op update (`before == after`) | No entry written (`record_change` returns `None`); configurable via `record_noops=True` |
| Ignored-only change (e.g. only `updated_at`) | Treated as a no-op |
| `None` vs missing key | Distinct: `{"a": None}` → `{}` is a `remove` |
| Bool vs int, int vs float, `Decimal` scale | Strict, so recorded as changes. Quantize money before saving |
| Floats NaN/Inf | `CanonicalizationError`, as there is no canonical form |
| Non-string dict keys | `CanonicalizationError`, because JSON keys are strings and silent coercion could collide (`1` vs `"1"`) |
| Keys beginning with `$` | Escaped, so they cannot spoof tagged types |
| Keys containing `.` / `[` | Safe, because paths are arrays |
| Naive datetimes | Accepted inside record values (encoded as given). `recorded_at` is always UTC |
| Clock skew / backwards clock | Harmless: order comes from `seq`, and `recorded_at` is informational |
| `record_type` containing `:` | Rejected to avoid stream-id collisions (`a:b`+`c` vs `a`+`b:c`) |
| Delete then re-create same id | Same stream continues: `delete` at seq n, `create` at n+1. History is never reset |
| Concurrent writers, same record | CAS on `(stream_id, seq)` + bounded retry. `ConcurrencyConflict` raised after `max_retries` |
| Very large / deep records | Depth cap 64. Lists without identity keys diff by position (O(n)) |
| Duplicate identity keys in a list | That list is diffed as a single value (correct but less granular) |
| Key rotation | New `key_id` for new entries. The keyring keeps old keys for verification |
| Missing key at verify time | `UNKNOWN_KEY` issue, not a crash |
| Postgres port: sequence gaps from uncommitted txns | Checkpoint watermark must use commit order or a lag window (documented in store interface) |
| GDPR/DPDP erasure request | Redacted fields hold only keyed fingerprints. Destroying the redaction key crypto-shreds them without breaking the chain |

## 5. Module layout

```
tamperlog/
  canonical.py   encode/decode + canonical_json
  diff.py        FieldChange, DiffOptions, diff(), path patterns, redaction
  crypto.py      Keyring, HMAC/SHA helpers, Merkle root
  entry.py       AuditEntry, Checkpoint (+ hashing, (de)serialisation)
  store.py       AuditStore protocol, InMemoryStore, SQLiteStore
  verify.py      Issue, VerificationReport, verify_stream, verify_checkpoints
  log.py         AuditLog facade: record_change, history, checkpoint, verify_all
  cli.py         `python -m tamperlog verify --db ...`
  errors.py      exception hierarchy
```
