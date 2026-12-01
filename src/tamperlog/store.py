"""Storage backends.

A store is deliberately dumb: it persists opaque payloads and enforces exactly one
invariant — ``(stream_id, seq)`` is unique — which the log uses as a
compare-and-set for optimistic concurrency. All integrity checking lives in
``verify.py``, so a store never has to be trusted.

Porting to another database (e.g. Postgres) means implementing
:class:`AuditStore`. Note for MVCC databases: ``heads_since`` must not skip rows
whose insertion id is lower than the watermark but which committed later (sequence
gaps from in-flight transactions). Use a commit-ordered id or exclude rows newer
than a short lag window.
"""

from __future__ import annotations

import sqlite3
import threading
from dataclasses import dataclass
from typing import Iterator, Protocol, Sequence

from .entry import AuditEntry, Checkpoint
from .errors import ConcurrencyConflict, StoreError


@dataclass(frozen=True)
class StoredRow:
    gid: int
    stream_id: str
    seq: int
    hash: str
    payload: str


class AuditStore(Protocol):
    def head(self, stream_id: str) -> tuple[int, str] | None: ...
    def append(self, entries: Sequence[AuditEntry]) -> None: ...
    def iter_stream(self, stream_id: str, from_seq: int = 1) -> Iterator[StoredRow]: ...
    def row_at(self, stream_id: str, seq: int) -> StoredRow | None: ...
    def stream_ids(self) -> Iterator[str]: ...
    def heads_since(self, watermark: int) -> tuple[list[tuple[str, int, str]], int]: ...
    def first_seqs_since(self, watermark: int) -> list[tuple[str, int]]: ...
    def count(self) -> int: ...
    def append_checkpoint(self, checkpoint: Checkpoint) -> None: ...
    def iter_checkpoints(self, from_seq: int = 1) -> Iterator[str]: ...
    def latest_checkpoint(self) -> str | None: ...


# --------------------------------------------------------------------------
class InMemoryStore:
    """Thread-safe in-memory store, for tests and examples."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._rows: list[StoredRow] = []                 # global insertion order
        self._streams: dict[str, list[StoredRow]] = {}
        self._checkpoints: list[tuple[int, str]] = []

    def head(self, stream_id):
        with self._lock:
            rows = self._streams.get(stream_id)
            return (rows[-1].seq, rows[-1].hash) if rows else None

    def append(self, entries):
        with self._lock:
            pending: dict[str, int] = {}
            for e in entries:  # check every CAS before mutating anything (atomic batch)
                rows = self._streams.get(e.stream_id, [])
                expected = pending.get(e.stream_id, rows[-1].seq if rows else 0) + 1
                if e.seq != expected:
                    raise ConcurrencyConflict(e.stream_id, e.seq)
                pending[e.stream_id] = e.seq
            for e in entries:
                row = StoredRow(len(self._rows) + 1, e.stream_id, e.seq, e.hash, e.to_json())
                self._rows.append(row)
                self._streams.setdefault(e.stream_id, []).append(row)

    def iter_stream(self, stream_id, from_seq=1):
        with self._lock:
            rows = list(self._streams.get(stream_id, []))
        return iter([r for r in rows if r.seq >= from_seq])

    def row_at(self, stream_id, seq):
        with self._lock:
            for r in self._streams.get(stream_id, []):
                if r.seq == seq:
                    return r
        return None

    def stream_ids(self):
        with self._lock:
            return iter(sorted(self._streams))

    def heads_since(self, watermark):
        with self._lock:
            newer = self._rows[watermark:]
            heads: dict[str, StoredRow] = {}
            for r in newer:
                heads[r.stream_id] = r
            return ([(s, r.seq, r.hash) for s, r in sorted(heads.items())],
                    len(self._rows))

    def first_seqs_since(self, watermark):
        with self._lock:
            first: dict[str, int] = {}
            for r in self._rows[watermark:]:
                first.setdefault(r.stream_id, r.seq)
            return sorted(first.items())

    def count(self):
        with self._lock:
            return len(self._rows)

    def append_checkpoint(self, checkpoint):
        with self._lock:
            expected = (self._checkpoints[-1][0] if self._checkpoints else 0) + 1
            if checkpoint.seq != expected:
                raise ConcurrencyConflict("<checkpoints>", checkpoint.seq)
            self._checkpoints.append((checkpoint.seq, checkpoint.to_json()))

    def iter_checkpoints(self, from_seq=1):
        with self._lock:
            return iter([p for s, p in self._checkpoints if s >= from_seq])

    def latest_checkpoint(self):
        with self._lock:
            return self._checkpoints[-1][1] if self._checkpoints else None

    # Test hook: direct access, as an attacker with DB access would have.
    def _replace_row(self, stream_id: str, seq: int, *, payload: str | None = None,
                     hash: str | None = None, delete: bool = False) -> None:
        with self._lock:
            rows = self._streams[stream_id]
            idx = next(i for i, r in enumerate(rows) if r.seq == seq)
            old = rows[idx]
            g = next(i for i, r in enumerate(self._rows) if r is old)
            if delete:
                rows.pop(idx)
                self._rows.pop(g)
                if not rows:
                    del self._streams[stream_id]
                return
            new = StoredRow(old.gid, old.stream_id, old.seq,
                            hash if hash is not None else old.hash,
                            payload if payload is not None else old.payload)
            rows[idx] = new
            self._rows[g] = new


# --------------------------------------------------------------------------
_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_entries (
    gid         INTEGER PRIMARY KEY AUTOINCREMENT,
    stream_id   TEXT    NOT NULL,
    seq         INTEGER NOT NULL,
    hash        TEXT    NOT NULL,
    recorded_at TEXT    NOT NULL,
    payload     TEXT    NOT NULL,
    UNIQUE (stream_id, seq)
);
CREATE TABLE IF NOT EXISTS audit_checkpoints (
    seq     INTEGER PRIMARY KEY,
    hash    TEXT NOT NULL,
    payload TEXT NOT NULL
);
"""


class SQLiteStore:
    """Durable single-file store (WAL mode, one connection per thread).

    ``synchronous=NORMAL`` in WAL mode survives process crashes; use
    ``durable=True`` (``synchronous=FULL``) to also survive power loss.
    """

    def __init__(self, path: str, *, durable: bool = False, timeout: float = 30.0):
        self.path = path
        self._durable = durable
        self._timeout = timeout
        self._local = threading.local()
        self._all_conns: list[sqlite3.Connection] = []
        self._conns_lock = threading.Lock()
        self._conn().executescript(_SCHEMA)

    # -- connection management ------------------------------------------
    def _conn(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(self.path, timeout=self._timeout,
                                   isolation_level=None, check_same_thread=False)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute(f"PRAGMA synchronous={'FULL' if self._durable else 'NORMAL'}")
            conn.execute(f"PRAGMA busy_timeout={int(self._timeout * 1000)}")
            self._local.conn = conn
            with self._conns_lock:
                self._all_conns.append(conn)
        return conn

    class _Tx:
        def __init__(self, conn):
            self.conn = conn

        def __enter__(self):
            self.conn.execute("BEGIN IMMEDIATE")
            return self.conn

        def __exit__(self, exc_type, exc, tb):
            self.conn.execute("ROLLBACK" if exc_type else "COMMIT")
            return False

    def _tx(self):
        return self._Tx(self._conn())

    def __enter__(self) -> "SQLiteStore":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def close(self) -> None:
        with self._conns_lock:
            for conn in self._all_conns:
                conn.close()
            self._all_conns.clear()
        self._local = threading.local()

    # -- AuditStore ------------------------------------------------------
    def head(self, stream_id):
        row = self._conn().execute(
            "SELECT seq, hash FROM audit_entries WHERE stream_id=? ORDER BY seq DESC LIMIT 1",
            (stream_id,)).fetchone()
        return (row[0], row[1]) if row else None

    def append(self, entries):
        if not entries:
            return
        try:
            with self._tx() as conn:
                # The UNIQUE constraint rejects duplicates; we must also reject a
                # skipped seq (stale head + 2), so check contiguity explicitly.
                pending: dict[str, int] = {}
                for e in entries:
                    if e.stream_id not in pending:
                        row = conn.execute(
                            "SELECT MAX(seq) FROM audit_entries WHERE stream_id=?",
                            (e.stream_id,)).fetchone()
                        pending[e.stream_id] = row[0] or 0
                    if e.seq != pending[e.stream_id] + 1:
                        raise ConcurrencyConflict(e.stream_id, e.seq)
                    pending[e.stream_id] = e.seq
                conn.executemany(
                    "INSERT INTO audit_entries(stream_id, seq, hash, recorded_at, payload) "
                    "VALUES (?,?,?,?,?)",
                    [(e.stream_id, e.seq, e.hash, e.recorded_at, e.to_json()) for e in entries])
        except sqlite3.IntegrityError as exc:
            e = entries[0]
            raise ConcurrencyConflict(e.stream_id, e.seq) from exc
        except sqlite3.Error as exc:
            raise StoreError(str(exc)) from exc

    def iter_stream(self, stream_id, from_seq=1):
        cur = self._conn().execute(
            "SELECT gid, stream_id, seq, hash, payload FROM audit_entries "
            "WHERE stream_id=? AND seq>=? ORDER BY seq", (stream_id, from_seq))
        for row in cur:
            yield StoredRow(*row)

    def row_at(self, stream_id, seq):
        row = self._conn().execute(
            "SELECT gid, stream_id, seq, hash, payload FROM audit_entries "
            "WHERE stream_id=? AND seq=?", (stream_id, seq)).fetchone()
        return StoredRow(*row) if row else None

    def stream_ids(self):
        cur = self._conn().execute("SELECT DISTINCT stream_id FROM audit_entries ORDER BY stream_id")
        for (sid,) in cur:
            yield sid

    def heads_since(self, watermark):
        conn = self._conn()
        conn.execute("BEGIN")  # one consistent snapshot for both queries
        try:
            new_wm = conn.execute("SELECT COALESCE(MAX(gid), 0) FROM audit_entries").fetchone()[0]
            # SQLite returns the bare columns from the row holding MAX(seq).
            rows = conn.execute(
                "SELECT stream_id, MAX(seq), hash FROM audit_entries "
                "WHERE gid > ? AND gid <= ? GROUP BY stream_id ORDER BY stream_id",
                (watermark, new_wm)).fetchall()
        finally:
            conn.execute("COMMIT")
        return [(s, q, h) for s, q, h in rows], new_wm

    def first_seqs_since(self, watermark):
        return [tuple(r) for r in self._conn().execute(
            "SELECT stream_id, MIN(seq) FROM audit_entries WHERE gid > ? "
            "GROUP BY stream_id ORDER BY stream_id", (watermark,))]

    def count(self):
        return self._conn().execute("SELECT COUNT(*) FROM audit_entries").fetchone()[0]

    def append_checkpoint(self, checkpoint):
        try:
            with self._tx() as conn:
                last = conn.execute("SELECT COALESCE(MAX(seq),0) FROM audit_checkpoints").fetchone()[0]
                if checkpoint.seq != last + 1:
                    raise ConcurrencyConflict("<checkpoints>", checkpoint.seq)
                conn.execute("INSERT INTO audit_checkpoints(seq, hash, payload) VALUES (?,?,?)",
                             (checkpoint.seq, checkpoint.hash, checkpoint.to_json()))
        except sqlite3.IntegrityError as exc:
            raise ConcurrencyConflict("<checkpoints>", checkpoint.seq) from exc

    def iter_checkpoints(self, from_seq=1):
        for (payload,) in self._conn().execute(
                "SELECT payload FROM audit_checkpoints WHERE seq >= ? ORDER BY seq", (from_seq,)):
            yield payload

    def latest_checkpoint(self):
        row = self._conn().execute(
            "SELECT payload FROM audit_checkpoints ORDER BY seq DESC LIMIT 1").fetchone()
        return row[0] if row else None
