"""Field-level diffs between two versions of a record.

Paths are tuples of segments:
  * ``str``  – a dict key
  * ``int``  – a list position
  * ``dict`` – a list item matched by identity, e.g. ``{"id": "R-7"}``

Patterns (for ``ignore``, ``redact`` and ``list_keys``) are dotted strings:
``"bank.account_number"``, ``"rates.*.amount"``, ``"**.ssn"``. ``*`` matches
exactly one segment, ``**`` matches zero or more. List positions/identities only
match wildcards. Paths are stored as arrays, so keys containing dots are safe in
the *data*; patterns simply cannot target such keys individually.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Iterator, Mapping, Sequence

from .canonical import Redacted, canonical_json, encode
from .errors import DiffError

MAX_DEPTH = 64

Segment = Any  # str | int | dict
Path = tuple


class _Missing:
    __slots__ = ()

    def __repr__(self) -> str:
        return "<missing>"

    def __bool__(self) -> bool:
        return False


MISSING: Any = _Missing()

ADD, REMOVE, CHANGE = "add", "remove", "change"


@dataclass(frozen=True)
class FieldChange:
    path: Path
    op: str
    old: Any = MISSING
    new: Any = MISSING

    @property
    def path_str(self) -> str:
        return render_path(self.path)

    def to_dict(self) -> dict:
        """JSON-safe, type-tagged representation used in audit entries."""
        out: dict = {"path": encode(list(self.path)), "op": self.op}
        if self.old is not MISSING:
            out["old"] = encode(self.old)
        if self.new is not MISSING:
            out["new"] = encode(self.new)
        return out


@dataclass(frozen=True)
class DiffOptions:
    """Per-record-type diff configuration.

    ``list_keys`` maps a list's path pattern to the identity field of its items,
    e.g. ``{"assignments": "id"}``.
    """

    ignore: Sequence[str] = ()
    redact: Sequence[str] = ()
    list_keys: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        # Pre-split patterns once; matching runs on every visited node.
        object.__setattr__(self, "_ignore", [_split(p) for p in self.ignore])
        object.__setattr__(self, "_redact", [_split(p) for p in self.redact])
        object.__setattr__(self, "_list_keys", [(_split(p), k) for p, k in self.list_keys.items()])


def _split(pattern: str) -> tuple[str, ...]:
    if not pattern or any(not part for part in pattern.split(".")):
        raise DiffError(f"invalid path pattern {pattern!r}")
    return tuple(pattern.split("."))


def _seg_matches(pat: str, seg: Segment) -> bool:
    if pat == "*":
        return True
    return isinstance(seg, str) and seg == pat


def path_matches(pattern: Sequence[str], path: Sequence[Segment]) -> bool:
    """Full match of ``path`` against a split pattern (supports ``*`` and ``**``)."""
    if not pattern:
        return not path
    head, rest = pattern[0], pattern[1:]
    if head == "**":
        return any(path_matches(rest, path[i:]) for i in range(len(path) + 1))
    return bool(path) and _seg_matches(head, path[0]) and path_matches(rest, path[1:])


def _any_prefix_matches(patterns: Iterable[Sequence[str]], path: Sequence[Segment]) -> bool:
    return any(path_matches(p, path[:i]) for p in patterns for i in range(1, len(path) + 1))


def render_path(path: Iterable[Segment]) -> str:
    """Human-readable path: ``rates[id=R-7].amount``, ``skills[2]``."""
    out = ""
    for seg in path:
        if isinstance(seg, int) and not isinstance(seg, bool):
            out += f"[{seg}]"
        elif isinstance(seg, dict):
            (k, v), = seg.items()
            out += f"[{k}={v}]"
        else:
            out += ("." if out else "") + str(seg)
    return out or "<root>"


def _same(a: Any, b: Any) -> bool:
    """Type-strict equality: equal iff canonical encodings are equal."""
    if a is b:
        return True
    if type(a) is not type(b):
        return False
    if type(a) in _PLAIN:  # same-type str/int/bool: == is already type-strict
        return a == b
    return canonical_json(a) == canonical_json(b)


_PLAIN = (str, int, bool)


class _Differ:
    def __init__(self, options: DiffOptions, fingerprint: Callable[[Any], str] | None):
        if options.redact and fingerprint is None:
            raise DiffError("redact patterns configured but no fingerprint function supplied")
        self.opt = options
        self.fingerprint = fingerprint
        self._stack: set[int] = set()

    # -- helpers ---------------------------------------------------------
    # The walk visits parents before children and stops at ignored parents, so
    # a node only needs a *full*-path match; ancestors were already tested.
    def _ignored(self, path: Path) -> bool:
        return bool(path) and any(path_matches(p, path) for p in self.opt._ignore)

    def _redacted(self, path: Path) -> bool:
        return bool(path) and any(path_matches(p, path) for p in self.opt._redact)

    def _scrub(self, path: Path, value: Any, *, top: bool = True) -> Any:
        """Apply ignore + redact to a whole (added/removed/changed) value."""
        if value is MISSING or not (self.opt._redact or self.opt._ignore):
            return value
        # Only the top of an emitted value can sit below a redacted ancestor.
        if (_any_prefix_matches(self.opt._redact, path) if top else self._redacted(path)):
            return Redacted(self.fingerprint(value))  # type: ignore[misc]
        if isinstance(value, dict):
            return {k: self._scrub(path + (k,), v, top=False) for k, v in value.items()
                    if not self._ignored(path + (k,))}
        if isinstance(value, (list, tuple)):
            return [self._scrub(path + (i,), v, top=False) for i, v in enumerate(value)]
        return value

    def _emit(self, path: Path, op: str, old: Any, new: Any) -> FieldChange:
        return FieldChange(path, op, self._scrub(path, old), self._scrub(path, new))

    def _list_key(self, path: Path) -> str | None:
        for pattern, key in self.opt._list_keys:
            if path_matches(pattern, path):
                return key
        return None

    def _guard(self, value: Any, depth: int) -> None:
        if depth > MAX_DEPTH:
            raise DiffError(f"record nested deeper than {MAX_DEPTH} levels")
        if isinstance(value, (dict, list)) and id(value) in self._stack:
            raise DiffError("cyclic structure detected")

    # -- main walk -------------------------------------------------------
    def walk(self, path: Path, old: Any, new: Any, depth: int = 0) -> Iterator[FieldChange]:
        if self._ignored(path):
            return
        if old is MISSING:
            yield self._emit(path, ADD, MISSING, new)
            return
        if new is MISSING:
            yield self._emit(path, REMOVE, old, MISSING)
            return
        self._guard(old, depth)
        self._guard(new, depth)

        if isinstance(old, dict) and isinstance(new, dict):
            yield from self._walk_container(self._walk_dict, path, old, new, depth)
        elif isinstance(old, list) and isinstance(new, list):
            yield from self._walk_container(self._walk_list, path, old, new, depth)
        elif not _same(old, new):
            yield self._emit(path, CHANGE, old, new)

    def _walk_container(self, fn, path, old, new, depth):
        ids = (id(old), id(new))
        self._stack.update(ids)
        try:
            yield from fn(path, old, new, depth)
        finally:
            self._stack.difference_update(ids)

    def _walk_dict(self, path, old: dict, new: dict, depth):
        for key in sorted(set(old) | set(new), key=str):
            if not isinstance(key, str):
                raise DiffError(f"dict keys must be str, got {key!r} at {render_path(path)}")
            yield from self.walk(path + (key,), old.get(key, MISSING), new.get(key, MISSING), depth + 1)

    def _walk_list(self, path, old: list, new: list, depth):
        key = self._list_key(path)
        if key is not None:
            old_ix, new_ix = _index_by(old, key), _index_by(new, key)
            if old_ix is not None and new_ix is not None:
                for ident, item in new_ix.items():
                    seg = {key: ident}
                    yield from self.walk(path + (seg,), old_ix.get(ident, MISSING), item, depth + 1)
                for ident, item in old_ix.items():
                    if ident not in new_ix:
                        yield self._emit(path + ({key: ident},), REMOVE, item, MISSING)
                return
            # Identity missing/duplicated: compare the list atomically (still correct).
            if not _same(old, new):
                yield self._emit(path, CHANGE, old, new)
            return
        for i in range(max(len(old), len(new))):
            yield from self.walk(path + (i,),
                                 old[i] if i < len(old) else MISSING,
                                 new[i] if i < len(new) else MISSING, depth + 1)


def _index_by(items: list, key: str) -> dict | None:
    """Map identity -> item, or ``None`` if any identity is missing/duplicated/unhashable."""
    out: dict = {}
    for item in items:
        if not isinstance(item, dict) or key not in item:
            return None
        ident = item[key]
        if not isinstance(ident, (str, int)) or isinstance(ident, bool) or ident in out:
            return None
        out[ident] = item
    return out


def diff(before: Any, after: Any, options: DiffOptions | None = None,
         fingerprint: Callable[[Any], str] | None = None) -> list[FieldChange]:
    """Return the field-level changes turning ``before`` into ``after``.

    ``before=None`` means *created* and ``after=None`` means *deleted*; for dict
    records each top-level field is then reported as its own add/remove.
    ``fingerprint`` is required when ``options.redact`` is non-empty.
    """
    differ = _Differ(options or DiffOptions(), fingerprint)
    if before is None and after is None:
        return []
    if before is None:
        before = {} if isinstance(after, dict) else MISSING
    if after is None:
        after = {} if isinstance(before, dict) else MISSING
    return list(differ.walk((), before, after))


def apply_changes(record: Any, changes: Iterable[FieldChange]) -> Any:
    """Replay unredacted changes onto ``record`` (used to rebuild a past version).

    Only positional/keyed paths produced by :func:`diff` are supported.
    """
    import copy

    result = copy.deepcopy(record) if record is not None else {}
    # Positional list removals are always trailing indices; applying them last and
    # in descending order keeps the remaining indices valid.
    changes = list(changes)
    is_pos_remove = [c.op == REMOVE and c.path and isinstance(c.path[-1], int)
                     and not isinstance(c.path[-1], bool) for c in changes]
    ordered = [c for c, r in zip(changes, is_pos_remove) if not r]
    ordered += sorted((c for c, r in zip(changes, is_pos_remove) if r),
                      key=lambda c: c.path[-1], reverse=True)
    for ch in ordered:
        if not ch.path:
            result = None if ch.op == REMOVE else copy.deepcopy(ch.new)
            continue
        parent = result
        for seg in ch.path[:-1]:
            parent = _child(parent, seg)
        last = ch.path[-1]
        if ch.op == REMOVE:
            _delete(parent, last)
        else:
            _assign(parent, last, copy.deepcopy(ch.new))
    return result


def _child(container: Any, seg: Segment) -> Any:
    if isinstance(seg, dict):
        (k, v), = seg.items()
        return next(item for item in container if isinstance(item, dict) and item.get(k) == v)
    return container[seg]


def _assign(container: Any, seg: Segment, value: Any) -> None:
    if isinstance(seg, dict):
        (k, v), = seg.items()
        for i, item in enumerate(container):
            if isinstance(item, dict) and item.get(k) == v:
                container[i] = value
                return
        container.append(value)
    elif isinstance(container, list) and seg == len(container):
        container.append(value)
    else:
        container[seg] = value


def _delete(container: Any, seg: Segment) -> None:
    if isinstance(seg, dict):
        (k, v), = seg.items()
        container[:] = [i for i in container if not (isinstance(i, dict) and i.get(k) == v)]
    elif isinstance(container, list):
        container.pop(seg)
    else:
        del container[seg]
