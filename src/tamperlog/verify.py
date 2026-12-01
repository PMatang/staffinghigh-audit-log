"""Integrity verification for streams and checkpoints.

The verifier trusts nothing in the store except what it can recompute. It reports
*every* problem it finds rather than stopping at the first, and checks each link
against the stored hash of the previous entry so one edited row produces one
finding instead of a cascade.
"""

from __future__ import annotations

import json
import time
import zlib
from dataclasses import dataclass, field
from typing import Iterable

from .canonical import dumps_canonical
from .crypto import Keyring, constant_time_equal, genesis_hash, merkle_root
from .entry import ACTIONS, AuditEntry, Checkpoint, MalformedEntry, checkpoint_genesis
from .store import AuditStore, StoredRow

# Issue kinds
HASH_MISMATCH = "HASH_MISMATCH"            # content altered after sealing
BROKEN_LINK = "BROKEN_LINK"                # prev_hash does not match predecessor
SEQUENCE_GAP = "SEQUENCE_GAP"              # entries missing / duplicated / reordered
STREAM_MISMATCH = "STREAM_MISMATCH"        # entry belongs to another record
INDEX_MISMATCH = "INDEX_MISMATCH"          # indexed columns disagree with sealed payload
UNKNOWN_KEY = "UNKNOWN_KEY"                # sealed with a key not in the keyring
MALFORMED = "MALFORMED"                    # unparsable payload / invalid field
CHECKPOINT_INVALID = "CHECKPOINT_INVALID"  # checkpoint chain itself tampered
TRUNCATED = "TRUNCATED"                    # stream shorter than a checkpoint says
MISSING_STREAM = "MISSING_STREAM"          # whole stream deleted after checkpoint
CHECKPOINT_MISMATCH = "CHECKPOINT_MISMATCH"  # entry at checkpointed seq was replaced


@dataclass(frozen=True)
class Issue:
    kind: str
    stream_id: str
    seq: int | None
    detail: str

    def __str__(self) -> str:
        where = f"{self.stream_id}#{self.seq}" if self.seq is not None else self.stream_id
        return f"[{self.kind}] {where}: {self.detail}"


@dataclass
class VerificationReport:
    streams_checked: int = 0
    entries_checked: int = 0
    checkpoints_checked: int = 0
    issues: list[Issue] = field(default_factory=list)
    seconds: float = 0.0

    @property
    def ok(self) -> bool:
        return not self.issues

    def kinds(self) -> set[str]:
        return {i.kind for i in self.issues}

    def merge(self, other: "VerificationReport") -> None:
        self.streams_checked += other.streams_checked
        self.entries_checked += other.entries_checked
        self.checkpoints_checked += other.checkpoints_checked
        self.issues.extend(other.issues)

    def __str__(self) -> str:
        status = "OK" if self.ok else f"TAMPERING DETECTED ({len(self.issues)} issue(s))"
        lines = [f"{status}: {self.streams_checked} streams, {self.entries_checked} entries, "
                 f"{self.checkpoints_checked} checkpoints in {self.seconds:.3f}s"]
        lines += [f"  {i}" for i in self.issues]
        return "\n".join(lines)


def verify_stream(stream_id: str, rows: Iterable[StoredRow], keyring: Keyring, *,
                  anchor: tuple[int, str] | None = None) -> VerificationReport:
    """Verify one record's chain in a single streaming pass (O(1) memory).

    ``anchor=(seq, hash)`` starts verification after an already-trusted entry
    instead of at genesis; ``rows`` must then begin at ``seq + 1``.
    """
    report = VerificationReport(streams_checked=1)
    issues = report.issues
    expected_prev = anchor[1] if anchor else genesis_hash(stream_id)
    expected_seq = anchor[0] + 1 if anchor else 1

    for row in rows:
        report.entries_checked += 1
        try:
            entry = AuditEntry.from_json(row.payload)
        except MalformedEntry as exc:
            issues.append(Issue(MALFORMED, stream_id, row.seq, f"unparsable payload: {exc}"))
            expected_prev, expected_seq = row.hash, row.seq + 1
            continue

        if entry.stream_id != stream_id or row.stream_id != stream_id:
            issues.append(Issue(STREAM_MISMATCH, stream_id, row.seq,
                                f"sealed stream_id is {entry.stream_id!r}"))
        if entry.seq != row.seq or entry.hash != row.hash:
            issues.append(Issue(INDEX_MISMATCH, stream_id, row.seq,
                                "indexed seq/hash columns differ from sealed payload"))
        if entry.seq != expected_seq:
            if entry.seq > expected_seq:
                detail = f"expected seq {expected_seq}, found {entry.seq} (entries missing)"
            else:
                detail = f"expected seq {expected_seq}, found {entry.seq} (duplicate/reordered)"
            issues.append(Issue(SEQUENCE_GAP, stream_id, entry.seq, detail))
        if not constant_time_equal(entry.prev_hash, expected_prev):
            issues.append(Issue(BROKEN_LINK, stream_id, entry.seq,
                                "prev_hash does not match the preceding entry"))
        if entry.action not in ACTIONS:
            issues.append(Issue(MALFORMED, stream_id, entry.seq, f"invalid action {entry.action!r}"))
        if not keyring.has(entry.key_id):
            issues.append(Issue(UNKNOWN_KEY, stream_id, entry.seq,
                                f"key {entry.key_id!r} not in keyring"))
        else:
            try:
                ok = constant_time_equal(entry.compute_hash(keyring), entry.hash)
            except Exception as exc:  # malformed body that cannot be canonicalised
                issues.append(Issue(MALFORMED, stream_id, entry.seq, f"cannot hash: {exc}"))
                ok = True
            if not ok:
                issues.append(Issue(HASH_MISMATCH, stream_id, entry.seq,
                                    "content does not match its seal (entry was modified)"))
        expected_prev, expected_seq = entry.hash, entry.seq + 1
    return report


def head_leaf(stream_id: str, seq: int, hash_: str) -> bytes:
    return dumps_canonical([stream_id, seq, hash_]).encode("utf-8")


def verify_checkpoints(store: AuditStore, keyring: Keyring, *, shard: tuple[int, int] | None = None,
                       after: Checkpoint | None = None) -> VerificationReport:
    """Verify the checkpoint chain, then check every checkpointed head still exists.

    ``shard`` limits the (memory-heavy) head checks to one partition of streams;
    the checkpoint chain itself is always verified in full. ``after`` starts from
    an already-trusted checkpoint (e.g. the one anchored externally yesterday).
    """
    report = VerificationReport()
    issues = report.issues
    expected_prev, expected_seq = checkpoint_genesis(), 1
    if after is not None:
        expected_prev, expected_seq = after.hash, after.seq + 1
    known_heads: dict[str, tuple[int, str]] = {}
    total_entries = 0

    for payload in store.iter_checkpoints(expected_seq):
        report.checkpoints_checked += 1
        try:
            cp = Checkpoint.from_json(payload)
        except MalformedEntry as exc:
            issues.append(Issue(CHECKPOINT_INVALID, "<checkpoints>", None, f"unparsable: {exc}"))
            continue
        where = ("<checkpoints>", cp.seq)
        if cp.seq != expected_seq:
            issues.append(Issue(CHECKPOINT_INVALID, *where, f"expected checkpoint {expected_seq}"))
        if not constant_time_equal(cp.prev_hash, expected_prev):
            issues.append(Issue(CHECKPOINT_INVALID, *where, "prev_hash does not link"))
        if not keyring.has(cp.key_id):
            issues.append(Issue(UNKNOWN_KEY, *where, f"key {cp.key_id!r} not in keyring"))
        elif not constant_time_equal(cp.compute_hash(keyring), cp.hash):
            issues.append(Issue(CHECKPOINT_INVALID, *where, "checkpoint content does not match its seal"))
        if merkle_root(head_leaf(*h) for h in cp.heads) != cp.merkle_root:
            issues.append(Issue(CHECKPOINT_INVALID, *where, "merkle_root does not match heads"))
        for stream_id, seq, hash_ in cp.heads:
            if in_shard(stream_id, shard):
                known_heads[stream_id] = (seq, hash_)
        total_entries = cp.total_entries
        expected_prev, expected_seq = cp.hash, cp.seq + 1

    for stream_id, (seq, hash_) in sorted(known_heads.items()):
        row = store.row_at(stream_id, seq)
        if row is None:
            head = store.head(stream_id)
            if head is None:
                issues.append(Issue(MISSING_STREAM, stream_id, None,
                                    f"stream deleted; checkpoint recorded head at seq {seq}"))
            else:
                issues.append(Issue(TRUNCATED, stream_id, seq,
                                    f"checkpoint recorded seq {seq}, store ends at {head[0]}"))
        elif not constant_time_equal(row.hash, hash_):
            issues.append(Issue(CHECKPOINT_MISMATCH, stream_id, seq,
                                "entry differs from the one recorded in a checkpoint"))
    first_shard = shard is None or shard[0] == 0  # global count check runs once
    if report.checkpoints_checked and first_shard and store.count() < total_entries:
        issues.append(Issue(TRUNCATED, "<store>", None,
                            f"store holds {store.count()} entries, checkpoint recorded {total_entries}"))
    return report


def in_shard(stream_id: str, shard: tuple[int, int] | None) -> bool:
    """Stable stream partitioning so verification can be spread over N workers."""
    if shard is None:
        return True
    index, count = shard
    return zlib.crc32(stream_id.encode("utf-8")) % count == index


def verify_store(store: AuditStore, keyring: Keyring, *, shard: tuple[int, int] | None = None,
                 check_checkpoints: bool = True) -> VerificationReport:
    started = time.perf_counter()
    report = VerificationReport()
    for stream_id in list(store.stream_ids()):
        if in_shard(stream_id, shard):
            report.merge(verify_stream(stream_id, store.iter_stream(stream_id), keyring))
    if check_checkpoints:
        report.merge(verify_checkpoints(store, keyring, shard=shard))
    report.seconds = time.perf_counter() - started
    return report


def report_to_json(report: VerificationReport) -> str:
    return json.dumps({
        "ok": report.ok,
        "streams_checked": report.streams_checked,
        "entries_checked": report.entries_checked,
        "checkpoints_checked": report.checkpoints_checked,
        "seconds": round(report.seconds, 4),
        "issues": [i.__dict__ for i in report.issues],
    }, indent=2)


def verify_since(store: AuditStore, keyring: Keyring, trusted: Checkpoint) -> VerificationReport:
    """Incremental verification: only entries written after ``trusted``.

    Each changed stream is verified from its last entry before the checkpoint's
    watermark (taken as trusted) up to its head, and every newer checkpoint is
    verified. Cost is proportional to new writes, not history size; pair it with
    a periodic sharded full ``verify_store`` to re-check old entries.
    """
    started = time.perf_counter()
    report = VerificationReport()
    for stream_id, first_seq in store.first_seqs_since(trusted.watermark):
        anchor = None
        if first_seq > 1:
            prev = store.row_at(stream_id, first_seq - 1)
            if prev is None:
                report.issues.append(Issue(SEQUENCE_GAP, stream_id, first_seq - 1, "anchor entry missing"))
                continue
            anchor = (prev.seq, prev.hash)
        report.merge(verify_stream(stream_id, store.iter_stream(stream_id, first_seq), keyring, anchor=anchor))
    report.merge(verify_checkpoints(store, keyring, after=trusted))
    report.seconds = time.perf_counter() - started
    return report
