"""``AuditLog`` — the public facade that ties diffing, sealing and storage together."""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import random
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping

from .canonical import canonical_json, encode
from .crypto import Keyring, genesis_hash, merkle_root
from .diff import DiffOptions, FieldChange, apply_changes, diff
from .entry import AuditEntry, Checkpoint, checkpoint_genesis
from .errors import ConcurrencyConflict, ValidationError
from .store import AuditStore
from .verify import (VerificationReport, head_leaf, verify_checkpoints, verify_since, verify_store,
                     verify_stream)


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


@dataclass(frozen=True)
class ChangeRequest:
    """One audited write, for :meth:`AuditLog.record_many`."""

    record_type: str
    record_id: Any
    before: Any
    after: Any
    actor: str
    context: Mapping[str, Any] = field(default_factory=dict)


class AuditLog:
    """Record field-level changes into per-record hash chains and verify them.

    Parameters
    ----------
    store:          an :class:`~tamperlog.store.AuditStore` implementation.
    keyring:        HMAC keys; ``Keyring.unkeyed()`` for development only.
    redaction_key:  secret used to fingerprint redacted values (≥16 bytes). Keep it
                    separate from the chain key so it can be destroyed to
                    crypto-shred personal data without breaking verification.
    diff_options:   per-record-type :class:`DiffOptions` (ignore/redact/list_keys).
    record_noops:   write an entry even when an update changes nothing.
    max_retries:    optimistic-concurrency retries before raising ``ConcurrencyConflict``.
    clock / id_factory: injectable for deterministic tests.
    """

    def __init__(self, store: AuditStore, keyring: Keyring, *,
                 redaction_key: bytes | None = None,
                 diff_options: Mapping[str, DiffOptions] | None = None,
                 default_options: DiffOptions | None = None,
                 record_noops: bool = False,
                 max_retries: int = 8,
                 clock: Callable[[], dt.datetime] = utc_now,
                 id_factory: Callable[[], uuid.UUID] = uuid.uuid4):
        if redaction_key is not None and len(redaction_key) < 16:
            raise ValidationError("redaction_key must be at least 16 bytes")
        self.store = store
        self.keyring = keyring
        self._redaction_key = redaction_key
        self._options: dict[str, DiffOptions] = dict(diff_options or {})
        self._default_options = default_options or DiffOptions()
        self.record_noops = record_noops
        self.max_retries = max_retries
        self._clock = clock
        self._new_id = id_factory

    # -- configuration ---------------------------------------------------
    def configure(self, record_type: str, options: DiffOptions) -> None:
        _check_record_type(record_type)
        self._options[record_type] = options

    def options_for(self, record_type: str) -> DiffOptions:
        return self._options.get(record_type, self._default_options)

    @staticmethod
    def stream_id(record_type: str, record_id: Any) -> str:
        _check_record_type(record_type)
        return f"{record_type}:{_record_id(record_id)}"

    def fingerprint(self, value: Any) -> str:
        """Keyed fingerprint of a redacted value (lets auditors test a candidate value)."""
        if self._redaction_key is None:
            raise ValidationError("redaction configured but AuditLog has no redaction_key")
        return hmac.new(self._redaction_key, canonical_json(value), hashlib.sha256).hexdigest()[:32]

    # -- writing ---------------------------------------------------------
    def compute_changes(self, record_type: str, before: Any, after: Any) -> list[FieldChange]:
        opts = self.options_for(record_type)
        return diff(before, after, opts, self.fingerprint if opts.redact else None)

    def record_change(self, record_type: str, record_id: Any, before: Any, after: Any, *,
                      actor: str, context: Mapping[str, Any] | None = None) -> AuditEntry | None:
        """Diff ``before``→``after`` and append a sealed entry.

        Returns the stored entry, or ``None`` if nothing changed (an update whose
        diff is empty and ``record_noops`` is off).
        """
        req = ChangeRequest(record_type, record_id, before, after, actor, dict(context or {}))
        entries = self.record_many([req])
        return entries[0] if entries else None

    def record_many(self, requests: Iterable[ChangeRequest]) -> list[AuditEntry]:
        """Append many changes atomically in one store transaction (bulk imports,
        payroll runs). Several changes to the same record are chained in order."""
        prepared = [self._prepare(r) for r in requests]
        prepared = [p for p in prepared if p is not None]
        if not prepared:
            return []
        for attempt in range(self.max_retries + 1):
            heads: dict[str, tuple[int, str]] = {}
            entries: list[AuditEntry] = []
            now = self._clock().astimezone(dt.timezone.utc).isoformat(timespec="microseconds")
            for stream_id, req, action, changes in prepared:
                if stream_id not in heads:
                    heads[stream_id] = self.store.head(stream_id) or (0, genesis_hash(stream_id))
                seq, prev = heads[stream_id]
                entry = self._seal(stream_id, seq + 1, prev, now, req, action, changes)
                heads[stream_id] = (entry.seq, entry.hash)
                entries.append(entry)
            try:
                self.store.append(entries)
                return entries
            except ConcurrencyConflict:
                if attempt == self.max_retries:
                    raise
                time.sleep(random.uniform(0, 0.002 * (2 ** min(attempt, 6))))
        raise AssertionError("unreachable")  # pragma: no cover

    def _prepare(self, req: ChangeRequest):
        stream_id = self.stream_id(req.record_type, req.record_id)
        if not isinstance(req.actor, str) or not req.actor.strip():
            raise ValidationError("actor must be a non-empty string")
        if req.before is None and req.after is None:
            raise ValidationError("before and after cannot both be None")
        action = "create" if req.before is None else "delete" if req.after is None else "update"
        changes = self.compute_changes(req.record_type, req.before, req.after)
        if not changes and action == "update" and not self.record_noops:
            return None
        return stream_id, req, action, changes

    def _seal(self, stream_id, seq, prev_hash, now, req: ChangeRequest, action, changes) -> AuditEntry:
        unsealed = AuditEntry(
            stream_id=stream_id, seq=seq, entry_id=str(self._new_id()), recorded_at=now,
            record_type=req.record_type, record_id=_record_id(req.record_id), action=action,
            actor=req.actor, changes=[c.to_dict() for c in changes],
            context=encode(dict(req.context)), key_id=self.keyring.active, prev_hash=prev_hash)
        return _with_hash(unsealed, unsealed.compute_hash(self.keyring))

    # -- reading ---------------------------------------------------------
    def history(self, record_type: str, record_id: Any) -> list[AuditEntry]:
        """All entries for a record, oldest first (not verified — call verify_record)."""
        sid = self.stream_id(record_type, record_id)
        return [AuditEntry.from_json(r.payload) for r in self.store.iter_stream(sid)]

    def reconstruct(self, record_type: str, record_id: Any, at_seq: int | None = None) -> Any:
        """Rebuild the record as of ``at_seq`` by replaying changes (redacted fields
        come back as ``Redacted`` fingerprints)."""
        state: Any = None
        for entry in self.history(record_type, record_id):
            if at_seq is not None and entry.seq > at_seq:
                break
            state = None if entry.action == "delete" else apply_changes(state, entry.field_changes())
        return state

    # -- integrity -------------------------------------------------------
    def verify_record(self, record_type: str, record_id: Any) -> VerificationReport:
        sid = self.stream_id(record_type, record_id)
        started = time.perf_counter()
        report = verify_stream(sid, self.store.iter_stream(sid), self.keyring)
        report.seconds = time.perf_counter() - started
        return report

    def verify_all(self, *, shard: tuple[int, int] | None = None) -> VerificationReport:
        return verify_store(self.store, self.keyring, shard=shard)

    def verify_checkpoints(self) -> VerificationReport:
        return verify_checkpoints(self.store, self.keyring)

    def verify_since(self, trusted: Checkpoint) -> VerificationReport:
        """Incremental check of everything written after a trusted checkpoint."""
        return verify_since(self.store, self.keyring, trusted)

    def checkpoint(self, seq: int) -> Checkpoint | None:
        for payload in self.store.iter_checkpoints(seq):
            cp = Checkpoint.from_json(payload)
            return cp if cp.seq == seq else None
        return None

    def create_checkpoint(self, *, meta: Mapping[str, Any] | None = None,
                          force: bool = False) -> Checkpoint | None:
        """Seal the heads of all streams written since the previous checkpoint.

        Run this on a schedule (e.g. every minute) and ship ``checkpoint.hash`` to
        storage the database administrators cannot modify. Returns ``None`` when
        nothing changed, unless ``force``.
        """
        latest_raw = self.store.latest_checkpoint()
        latest = Checkpoint.from_json(latest_raw) if latest_raw else None
        watermark = latest.watermark if latest else 0
        heads, new_watermark = self.store.heads_since(watermark)
        if not heads and not force:
            return None
        unsealed = Checkpoint(
            seq=(latest.seq + 1) if latest else 1,
            created_at=self._clock().astimezone(dt.timezone.utc).isoformat(timespec="microseconds"),
            watermark=new_watermark,
            heads=[list(h) for h in heads],
            merkle_root=merkle_root(head_leaf(*h) for h in heads),
            total_entries=self.store.count(),
            key_id=self.keyring.active,
            prev_hash=latest.hash if latest else checkpoint_genesis(),
            meta=encode(dict(meta or {})),
        )
        sealed = _with_hash(unsealed, unsealed.compute_hash(self.keyring))
        self.store.append_checkpoint(sealed)
        return sealed


# -- helpers -----------------------------------------------------------------
def _with_hash(obj, value):
    from dataclasses import replace

    return replace(obj, hash=value)


def _check_record_type(record_type: str) -> None:
    if not isinstance(record_type, str) or not record_type or ":" in record_type:
        raise ValidationError(f"record_type must be a non-empty string without ':' (got {record_type!r})")


def _record_id(record_id: Any) -> str:
    if isinstance(record_id, bool) or not isinstance(record_id, (str, int, uuid.UUID)):
        raise ValidationError(f"record_id must be str, int or UUID (got {type(record_id).__name__})")
    rid = str(record_id)
    if not rid:
        raise ValidationError("record_id must not be empty")
    return rid
