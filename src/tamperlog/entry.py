"""Immutable audit entries and checkpoints, plus their hashing rules."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from typing import Any

from .canonical import decode, dumps_canonical
from .crypto import Keyring
from .diff import MISSING, FieldChange
from .errors import TamperlogError

FORMAT_VERSION = 1
ACTIONS = ("create", "update", "delete")


@dataclass(frozen=True)
class AuditEntry:
    stream_id: str
    seq: int
    entry_id: str
    recorded_at: str
    record_type: str
    record_id: str
    action: str
    actor: str
    changes: list            # list of FieldChange.to_dict() payloads (encoded)
    context: dict            # encoded JSON object
    key_id: str
    prev_hash: str
    hash: str = ""
    v: int = FORMAT_VERSION

    # -- hashing ---------------------------------------------------------
    def body(self) -> dict:
        """Everything that is sealed by the hash (i.e. all fields except ``hash``)."""
        data = asdict(self)
        data.pop("hash")
        return data

    def compute_hash(self, keyring: Keyring) -> str:
        return keyring.mac(self.key_id, dumps_canonical(self.body()).encode("utf-8"))

    # -- (de)serialisation ----------------------------------------------
    def to_json(self) -> str:
        return dumps_canonical(asdict(self))

    @classmethod
    def from_json(cls, payload: str) -> "AuditEntry":
        try:
            data = json.loads(payload)
            if not isinstance(data, dict):
                raise TypeError("payload is not an object")
            return cls(**data)
        except (TypeError, ValueError) as exc:
            raise MalformedEntry(str(exc)) from exc

    # -- convenience -----------------------------------------------------
    def field_changes(self) -> list[FieldChange]:
        """Decode stored changes back into :class:`FieldChange` objects."""
        out = []
        for ch in self.changes:
            out.append(FieldChange(
                path=tuple(decode(ch["path"])),
                op=ch["op"],
                old=decode(ch["old"]) if "old" in ch else MISSING,
                new=decode(ch["new"]) if "new" in ch else MISSING,
            ))
        return out

    def summary(self) -> str:
        parts = [f"{c.path_str}: {c.op}" for c in self.field_changes()]
        return f"#{self.seq} {self.action} by {self.actor} at {self.recorded_at} [{', '.join(parts)}]"


class MalformedEntry(TamperlogError, ValueError):
    """A stored payload could not be parsed into an entry/checkpoint."""


@dataclass(frozen=True)
class Checkpoint:
    seq: int
    created_at: str
    watermark: int                       # highest store insertion id covered
    heads: list                          # [[stream_id, seq, hash], ...] sorted by stream_id
    merkle_root: str
    total_entries: int
    key_id: str
    prev_hash: str
    hash: str = ""
    v: int = FORMAT_VERSION
    meta: dict = field(default_factory=dict)

    def body(self) -> dict:
        data = asdict(self)
        data.pop("hash")
        return data

    def compute_hash(self, keyring: Keyring) -> str:
        return keyring.mac(self.key_id, dumps_canonical(self.body()).encode("utf-8"))

    def to_json(self) -> str:
        return dumps_canonical(asdict(self))

    @classmethod
    def from_json(cls, payload: str) -> "Checkpoint":
        try:
            return cls(**json.loads(payload))
        except (TypeError, ValueError) as exc:
            raise MalformedEntry(str(exc)) from exc


def checkpoint_genesis() -> str:
    from .crypto import genesis_hash

    return genesis_hash("\x00checkpoints")


def as_plain(entry: AuditEntry) -> dict[str, Any]:
    """Entry as a plain dict (for APIs / exports)."""
    return asdict(entry)
