import datetime as dt
from decimal import Decimal

import pytest

from tamperlog import (AuditLog, ChangeRequest, ConcurrencyConflict, DiffOptions, InMemoryStore, Keyring,
                       Redacted, ValidationError, genesis_hash)
from tamperlog.crypto import UNKEYED

from .conftest import KEY, REDACTION_KEY, FixedClock, worker


def test_create_update_delete_chain(log):
    w = worker()
    e1 = log.record_change("worker", "W-1", None, w, actor="hr", context={"reason": "onboard"})
    w2 = dict(w, name="Asha R")
    e2 = log.record_change("worker", "W-1", w, w2, actor="hr")
    e3 = log.record_change("worker", "W-1", w2, None, actor="admin")
    assert [e.action for e in (e1, e2, e3)] == ["create", "update", "delete"]
    assert [e.seq for e in (e1, e2, e3)] == [1, 2, 3]
    assert e1.prev_hash == genesis_hash("worker:W-1")
    assert e2.prev_hash == e1.hash and e3.prev_hash == e2.hash
    assert e1.context == {"reason": "onboard"}
    assert [c.path_str for c in e2.field_changes()] == ["name"]
    assert log.verify_record("worker", "W-1").ok


def test_noop_and_ignored_only_updates_are_skipped(log):
    w = worker()
    log.record_change("worker", "W-1", None, w, actor="hr")
    assert log.record_change("worker", "W-1", w, dict(w), actor="hr") is None
    assert log.record_change("worker", "W-1", w, dict(w, updated_at="t9"), actor="hr") is None
    assert len(log.history("worker", "W-1")) == 1


def test_record_noops_option(store, keyring):
    log = AuditLog(store, keyring, record_noops=True)
    log.record_change("t", 1, None, {"a": 1}, actor="x")
    e = log.record_change("t", 1, {"a": 1}, {"a": 1}, actor="x")
    assert e is not None and e.changes == []


def test_sensitive_values_never_stored_in_clear(log, store):
    w = worker()
    log.record_change("worker", "W-1", None, w, actor="hr")
    log.record_change("worker", "W-1", w, dict(w, ssn="999-99-9999"), actor="hr")
    raw = "".join(r.payload for r in store.iter_stream("worker:W-1"))
    assert "123-45-6789" not in raw and "999-99-9999" not in raw and "000111" not in raw
    ch = log.history("worker", "W-1")[1].field_changes()[0]
    assert ch.path_str == "ssn" and isinstance(ch.old, Redacted)
    # an auditor holding the redaction key can confirm a candidate value
    assert ch.new == Redacted(log.fingerprint("999-99-9999"))


def test_redaction_without_key_is_rejected(store, keyring):
    log = AuditLog(store, keyring, default_options=DiffOptions(redact=["ssn"]))
    with pytest.raises(ValidationError):
        log.record_change("worker", 1, None, {"ssn": "1"}, actor="x")


def test_reconstruct_past_versions(log):
    w1 = worker()
    w2 = dict(w1, name="B", assignments=[{"id": "A-1", "rate": 450}, {"id": "A-2", "rate": 600}])
    w3 = dict(w2, assignments=[{"id": "A-2", "rate": 650}])
    for before, after in [(None, w1), (w1, w2), (w2, w3)]:
        log.record_change("worker", "W-1", before, after, actor="hr")
    v2 = log.reconstruct("worker", "W-1", at_seq=2)
    assert v2["name"] == "B" and len(v2["assignments"]) == 2
    v3 = log.reconstruct("worker", "W-1")
    assert v3["assignments"] == [{"id": "A-2", "rate": 650}]
    assert isinstance(v3["ssn"], Redacted)
    assert "updated_at" not in v3  # ignored fields are not audited
    log.record_change("worker", "W-1", w3, None, actor="hr")
    assert log.reconstruct("worker", "W-1") is None


def test_delete_then_recreate_continues_same_chain(log):
    log.record_change("t", 1, None, {"a": 1}, actor="x")
    log.record_change("t", 1, {"a": 1}, None, actor="x")
    e = log.record_change("t", 1, None, {"a": 2}, actor="x")
    assert e.seq == 3 and e.action == "create"
    assert log.verify_record("t", 1).ok


def test_record_many_is_atomic_and_chains_within_batch(log, store):
    reqs = [ChangeRequest("t", 1, None, {"v": 1}, "x"),
            ChangeRequest("t", 1, {"v": 1}, {"v": 2}, "x"),
            ChangeRequest("t", 2, None, {"v": 1}, "x")]
    entries = log.record_many(reqs)
    assert [(e.stream_id, e.seq) for e in entries] == [("t:1", 1), ("t:1", 2), ("t:2", 1)]
    assert entries[1].prev_hash == entries[0].hash
    assert log.verify_all().ok


def test_failed_batch_writes_nothing(store, keyring):
    log = AuditLog(store, keyring, max_retries=0)
    log.record_change("t", 1, None, {"v": 1}, actor="x")
    real_head = store.head
    store.head = lambda sid: None  # simulate a permanently stale reader
    try:
        with pytest.raises(ConcurrencyConflict):
            log.record_many([ChangeRequest("t", 2, None, {"v": 1}, "x"),
                             ChangeRequest("t", 1, {"v": 1}, {"v": 2}, "x")])
    finally:
        store.head = real_head
    assert store.count() == 1 and store.head("t:2") is None


def test_retry_recovers_from_conflict(store, keyring):
    log = AuditLog(store, keyring)
    log.record_change("t", 1, None, {"v": 1}, actor="x")
    calls = {"n": 0}
    real_head = store.head

    def stale_once(sid):
        calls["n"] += 1
        return None if calls["n"] == 1 else real_head(sid)

    store.head = stale_once
    try:
        e = log.record_change("t", 1, {"v": 1}, {"v": 2}, actor="x")
    finally:
        store.head = real_head
    assert e.seq == 2 and calls["n"] == 2


@pytest.mark.parametrize("kwargs", [
    dict(record_type="a:b", record_id=1, before=None, after={}, actor="x"),
    dict(record_type="", record_id=1, before=None, after={}, actor="x"),
    dict(record_type="t", record_id="", before=None, after={}, actor="x"),
    dict(record_type="t", record_id=True, before=None, after={}, actor="x"),
    dict(record_type="t", record_id=1.5, before=None, after={}, actor="x"),
    dict(record_type="t", record_id=1, before=None, after={}, actor=" "),
    dict(record_type="t", record_id=1, before=None, after=None, actor="x"),
])
def test_input_validation(log, kwargs):
    rt, rid, b, a, actor = kwargs.values()
    with pytest.raises(ValidationError):
        log.record_change(rt, rid, b, a, actor=actor)


def test_recorded_at_is_utc_even_if_clock_is_not():
    ist = dt.timezone(dt.timedelta(hours=5, minutes=30))
    log = AuditLog(InMemoryStore(), Keyring.unkeyed(),
                   clock=lambda: dt.datetime(2026, 12, 1, 12, 0, tzinfo=ist))
    e = log.record_change("t", 1, None, {"a": 1}, actor="x")
    assert e.recorded_at.startswith("2026-12-01T06:30:00") and e.recorded_at.endswith("+00:00")


def test_backwards_clock_does_not_break_ordering(store, keyring):
    times = iter([dt.datetime(2026, 12, 2, tzinfo=dt.timezone.utc), dt.datetime(2026, 12, 1, tzinfo=dt.timezone.utc)])
    log = AuditLog(store, keyring, clock=lambda: next(times))
    log.record_change("t", 1, None, {"a": 1}, actor="x")
    log.record_change("t", 1, {"a": 1}, {"a": 2}, actor="x")
    assert log.verify_all().ok


def test_rich_types_survive_storage(log):
    rec = {"rate": Decimal("472.50"), "start": dt.date(2026, 12, 1)}
    log.record_change("t", 1, None, rec, actor="x")
    assert log.reconstruct("t", 1) == rec


def test_key_rotation_old_entries_still_verify(store):
    old = AuditLog(store, Keyring.single("k1", KEY))
    old.record_change("t", 1, None, {"a": 1}, actor="x")
    rotated = Keyring({"k1": KEY, "k2": bytes(32 * [7])}, "k2")
    new = AuditLog(store, rotated)
    e = new.record_change("t", 1, {"a": 1}, {"a": 2}, actor="x")
    assert e.key_id == "k2"
    assert new.verify_all().ok


def test_keyring_validation():
    with pytest.raises(ValidationError):
        Keyring.single("k1", b"short")
    with pytest.raises(ValidationError):
        Keyring({"k1": KEY}, "k2")
    with pytest.raises(ValidationError):
        Keyring({UNKEYED: KEY}, UNKEYED)
    with pytest.raises(ValidationError):
        AuditLog(InMemoryStore(), Keyring.unkeyed(), redaction_key=b"short")


def test_crypto_shredding_keeps_chain_verifiable(store, keyring):
    """Destroying the redaction key (erasure request) must not break verification."""
    log = AuditLog(store, keyring, redaction_key=REDACTION_KEY,
                   default_options=DiffOptions(redact=["ssn"]))
    log.record_change("w", 1, None, {"ssn": "1"}, actor="x")
    shredded = AuditLog(store, keyring)  # no redaction key any more
    assert shredded.verify_all().ok


def test_checkpoint_incremental(log):
    log.record_change("t", 1, None, {"a": 1}, actor="x")
    log.record_change("t", 2, None, {"a": 1}, actor="x")
    cp1 = log.create_checkpoint()
    assert [h[0] for h in cp1.heads] == ["t:1", "t:2"] and cp1.total_entries == 2
    assert log.create_checkpoint() is None  # nothing new
    log.record_change("t", 2, {"a": 1}, {"a": 2}, actor="x")
    cp2 = log.create_checkpoint(meta={"anchor": "email"})
    assert cp2.heads == [["t:2", 2, log.history("t", 2)[-1].hash]]
    assert cp2.prev_hash == cp1.hash and cp2.seq == 2
    assert log.create_checkpoint(force=True).heads == []
    assert log.verify_all().ok and log.verify_checkpoints().checkpoints_checked == 3


def test_report_str_and_json(populated):
    from tamperlog.verify import report_to_json

    report = populated.verify_all()
    assert str(report).startswith("OK: 3 streams, 9 entries")
    assert '"ok": true' in report_to_json(report)


def test_sharded_verification_covers_every_stream(populated):
    total = sum(populated.verify_all(shard=(i, 4)).streams_checked for i in range(4))
    assert total == 3
