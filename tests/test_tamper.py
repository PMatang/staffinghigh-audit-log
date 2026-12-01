"""Attack scenarios: someone with write access to the audit store edits history.

Each test tampers with the underlying storage directly (raw SQL / raw rows), exactly
as a malicious DBA or a compromised service account could, then asserts that
verification reports the right kind of issue at the right place.
"""

import json
import sqlite3
from contextlib import closing

import pytest

from tamperlog import AuditEntry, AuditLog, InMemoryStore, Keyring, SQLiteStore
from tamperlog.crypto import genesis_hash
from tamperlog.verify import (BROKEN_LINK, CHECKPOINT_INVALID, CHECKPOINT_MISMATCH, HASH_MISMATCH,
                              INDEX_MISMATCH, MALFORMED, MISSING_STREAM, SEQUENCE_GAP, STREAM_MISMATCH,
                              TRUNCATED, UNKNOWN_KEY)

# --- raw tampering helpers (work for both backends) ----------------------------


def raw_rows(store, stream_id):
    return {r.seq: r for r in store.iter_stream(stream_id)}


def set_payload(store, stream_id, seq, payload, hash_=None):
    if isinstance(store, InMemoryStore):
        store._replace_row(stream_id, seq, payload=payload, hash=hash_)
    else:
        with closing(sqlite3.connect(store.path)) as c, c:
            c.execute("UPDATE audit_entries SET payload=?, hash=COALESCE(?, hash) WHERE stream_id=? AND seq=?",
                      (payload, hash_, stream_id, seq))


def delete_row(store, stream_id, seq):
    if isinstance(store, InMemoryStore):
        store._replace_row(stream_id, seq, delete=True)
    else:
        with closing(sqlite3.connect(store.path)) as c, c:
            c.execute("DELETE FROM audit_entries WHERE stream_id=? AND seq=?", (stream_id, seq))


def edit_entry(store, stream_id, seq, **fields):
    data = json.loads(raw_rows(store, stream_id)[seq].payload)
    data.update(fields)
    return data


def dump(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"))


def kinds(report):
    return {(i.kind, i.stream_id, i.seq) for i in report.issues}


# --- scenarios -------------------------------------------------------------------


def test_clean_log_verifies(populated):
    report = populated.verify_all()
    assert report.ok and report.entries_checked == 9 and report.streams_checked == 3


def test_edited_value_detected_exactly_once(populated, store):
    data = edit_entry(store, "worker:W-2", 3)
    data["changes"][0]["new"] = 999  # quietly change a pay rate
    set_payload(store, "worker:W-2", 3, dump(data))
    report = populated.verify_all()
    assert kinds(report) == {(HASH_MISMATCH, "worker:W-2", 3)}


@pytest.mark.parametrize("field,value", [("actor", "someone-else"), ("recorded_at", "2020-01-01T00:00:00+00:00"),
                                         ("action", "create"), ("context", {"reason": "forged"})])
def test_edited_metadata_detected(populated, store, field, value):
    set_payload(store, "worker:W-1", 2, dump(edit_entry(store, "worker:W-1", 2, **{field: value})))
    assert HASH_MISMATCH in populated.verify_all().kinds()


def test_rehash_without_key_detected(populated, store):
    """Attacker edits an entry and recomputes a plain SHA-256: HMAC seal still fails."""
    import hashlib

    data = edit_entry(store, "worker:W-1", 2, actor="mallory")
    data.pop("hash")
    data["hash"] = hashlib.sha256(dump(data).encode()).hexdigest()
    set_payload(store, "worker:W-1", 2, dump(data), data["hash"])
    report = populated.verify_all()
    assert (HASH_MISMATCH, "worker:W-1", 2) in kinds(report)
    assert (BROKEN_LINK, "worker:W-1", 3) in kinds(report)  # successor no longer links


def test_deleted_middle_entry_detected(populated, store):
    delete_row(store, "worker:W-1", 2)
    k = populated.verify_all().kinds()
    assert {SEQUENCE_GAP, BROKEN_LINK} <= k


def test_deleted_first_entry_detected(populated, store):
    delete_row(store, "worker:W-3", 1)
    assert {SEQUENCE_GAP, BROKEN_LINK} <= populated.verify_all().kinds()


def test_deleted_tail_needs_checkpoint(populated, store):
    populated.create_checkpoint()
    delete_row(store, "worker:W-1", 3)
    report = populated.verify_all()
    assert (TRUNCATED, "worker:W-1", 3) in kinds(report)


def test_deleted_tail_without_checkpoint_is_undetectable_by_chain_alone(populated, store):
    """Documents the known limitation that checkpoints exist to close."""
    delete_row(store, "worker:W-1", 3)
    assert populated.verify_all().ok


def test_deleted_whole_stream_detected_via_checkpoint(populated, store):
    populated.create_checkpoint()
    for seq in (1, 2, 3):
        delete_row(store, "worker:W-2", seq)
    report = populated.verify_all()
    assert (MISSING_STREAM, "worker:W-2", None) in kinds(report)
    assert TRUNCATED in report.kinds()  # total entry count also dropped


def test_swapped_entries_detected(populated, store):
    rows = raw_rows(store, "worker:W-1")
    set_payload(store, "worker:W-1", 2, rows[3].payload, rows[3].hash)
    set_payload(store, "worker:W-1", 3, rows[2].payload, rows[2].hash)
    k = populated.verify_all().kinds()
    assert {INDEX_MISMATCH, SEQUENCE_GAP, BROKEN_LINK} <= k


def test_entry_copied_from_another_record_detected(populated, store):
    other = raw_rows(store, "worker:W-2")[2]
    set_payload(store, "worker:W-1", 2, other.payload, other.hash)
    k = populated.verify_all().kinds()
    assert STREAM_MISMATCH in k and BROKEN_LINK in k


def test_forged_entry_appended_without_key_detected(populated, store):
    rows = raw_rows(store, "worker:W-1")
    forged_log = AuditLog(InMemoryStore(), Keyring.single("k1", b"attacker-guess-key-32-bytes!!!!!"))
    forged = forged_log.record_change("worker", "W-1", None, {"name": "x"}, actor="mallory")
    from dataclasses import replace

    forged = replace(forged, seq=4, prev_hash=rows[3].hash)
    store.append([forged]) if isinstance(store, InMemoryStore) else _sql_insert(store, forged)
    assert kinds(populated.verify_all()) == {(HASH_MISMATCH, "worker:W-1", 4)}


def _sql_insert(store, e):
    with closing(sqlite3.connect(store.path)) as c, c:
        c.execute("INSERT INTO audit_entries(stream_id, seq, hash, recorded_at, payload) VALUES (?,?,?,?,?)",
                  (e.stream_id, e.seq, e.hash, e.recorded_at, e.to_json()))


def test_index_column_tamper_detected(populated, store):
    row = raw_rows(store, "worker:W-1")[1]
    set_payload(store, "worker:W-1", 1, row.payload, "0" * 64)
    assert INDEX_MISMATCH in populated.verify_all().kinds()


def test_garbage_payload_reported_not_crash(populated, store):
    set_payload(store, "worker:W-1", 2, "{not json")
    k = populated.verify_all().kinds()
    assert MALFORMED in k


def test_unknown_key_reported(populated, store):
    set_payload(store, "worker:W-1", 1, dump(edit_entry(store, "worker:W-1", 1, key_id="k-stolen")))
    assert UNKNOWN_KEY in populated.verify_all().kinds()


def test_unkeyed_entry_rejected_in_keyed_deployment(populated, store):
    """Downgrade attack: swap in a plain-SHA256 entry with key_id='sha256'."""
    import hashlib

    data = edit_entry(store, "worker:W-1", 1, key_id="sha256", actor="mallory")
    data.pop("hash")
    data["hash"] = hashlib.sha256(dump(data).encode()).hexdigest()
    set_payload(store, "worker:W-1", 1, dump(data), data["hash"])
    assert UNKNOWN_KEY in populated.verify_all().kinds()


def test_checkpoint_tamper_detected(populated, store):
    populated.create_checkpoint()
    cp = json.loads(store.latest_checkpoint())
    cp["heads"] = cp["heads"][:-1]  # try to hide a stream from the checkpoint
    if isinstance(store, InMemoryStore):
        store._checkpoints[-1] = (1, dump(cp))
    else:
        with closing(sqlite3.connect(store.path)) as c, c:
            c.execute("UPDATE audit_checkpoints SET payload=? WHERE seq=1", (dump(cp),))
    assert CHECKPOINT_INVALID in populated.verify_all().kinds()


def test_entry_replaced_after_checkpoint_detected(populated, store):
    """Even a correctly re-sealed replacement (stolen key) contradicts the checkpoint."""
    populated.create_checkpoint()
    rows = raw_rows(store, "worker:W-1")
    entry = AuditEntry.from_json(rows[3].payload)
    from dataclasses import replace

    forged = replace(entry, actor="mallory")
    forged = replace(forged, hash=forged.compute_hash(populated.keyring))
    set_payload(store, "worker:W-1", 3, forged.to_json(), forged.hash)
    report = populated.verify_all()
    assert kinds(report) == {(CHECKPOINT_MISMATCH, "worker:W-1", 3)}


def test_unkeyed_mode_detects_naive_edit():
    log = AuditLog(InMemoryStore(), Keyring.unkeyed())
    log.record_change("t", 1, None, {"a": 1}, actor="x")
    data = json.loads(raw_rows(log.store, "t:1")[1].payload)
    data["actor"] = "y"
    log.store._replace_row("t:1", 1, payload=dump(data))
    assert HASH_MISMATCH in log.verify_all().kinds()
    assert genesis_hash("t:1") == data["prev_hash"]


def test_sqlite_store_persists_across_reopen(tmp_path):
    path = str(tmp_path / "a.db")
    keyring = Keyring.single("k1", bytes(range(32)))
    s1 = SQLiteStore(path)
    AuditLog(s1, keyring).record_change("t", 1, None, {"a": 1}, actor="x")
    s1.close()
    with SQLiteStore(path) as s2:
        assert AuditLog(s2, keyring).verify_all().ok


# --- incremental + sharded verification -------------------------------------------


def test_incremental_verification_checks_only_new_writes(populated, store):
    trusted = populated.create_checkpoint()
    populated.record_change("worker", "W-1", {"a": 0}, {"a": 1}, actor="x")   # seq 4 on existing stream
    populated.record_change("worker", "W-9", None, {"a": 1}, actor="x")       # brand-new stream
    populated.create_checkpoint()
    report = populated.verify_since(trusted)
    assert report.ok and report.entries_checked == 2 and report.checkpoints_checked == 1

    data = edit_entry(store, "worker:W-1", 4, actor="mallory")
    set_payload(store, "worker:W-1", 4, dump(data))
    assert kinds(populated.verify_since(trusted)) == {(HASH_MISMATCH, "worker:W-1", 4)}


def test_incremental_detects_rewritten_checkpoint_after_trusted(populated, store):
    trusted = populated.create_checkpoint()
    populated.record_change("worker", "W-1", {"a": 0}, {"a": 1}, actor="x")
    populated.create_checkpoint()
    cp = json.loads(store.latest_checkpoint())
    cp["prev_hash"] = "0" * 64
    if isinstance(store, InMemoryStore):
        store._checkpoints[-1] = (2, dump(cp))
    else:
        with closing(sqlite3.connect(store.path)) as c, c:
            c.execute("UPDATE audit_checkpoints SET payload=? WHERE seq=2", (dump(cp),))
    assert CHECKPOINT_INVALID in populated.verify_since(trusted).kinds()
    assert populated.checkpoint(1) == trusted and populated.checkpoint(99) is None


def test_sharded_checkpoint_checks_find_truncation_in_exactly_one_shard(populated, store):
    populated.create_checkpoint()
    delete_row(store, "worker:W-2", 3)
    found = [TRUNCATED in populated.verify_all(shard=(i, 3)).kinds() for i in range(3)]
    assert sum(found) >= 1
    hits = [i for i in range(3) if (TRUNCATED, "worker:W-2", 3) in kinds(populated.verify_all(shard=(i, 3)))]
    assert len(hits) == 1
