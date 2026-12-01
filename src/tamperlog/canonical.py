"""Deterministic, type-preserving JSON encoding.

Hashes are only meaningful if the same logical value always produces the same
bytes. ``encode`` converts Python values into a JSON-compatible tree, tagging
types JSON lacks; ``canonical_json`` serialises that tree with sorted keys and no
insignificant whitespace. ``decode`` reverses ``encode``.
"""

from __future__ import annotations

import base64
import datetime as dt
import json
import math
import uuid
from decimal import Decimal
from typing import Any

from .errors import CanonicalizationError

TAG = "$t"
VALUE = "v"
_ESCAPE = "$"

JsonValue = Any  # None | bool | int | float | str | list | dict


def _escape_key(key: str) -> str:
    # Any user key starting with "$" gains one extra "$" so that it can never be
    # confused with the "$t" type tag.
    return _ESCAPE + key if key.startswith(_ESCAPE) else key


def _unescape_key(key: str) -> str:
    return key[1:] if key.startswith(_ESCAPE + _ESCAPE) else key


def encode(value: Any, *, _depth: int = 0) -> JsonValue:
    """Convert ``value`` into a JSON-safe tree with explicit type tags."""
    if _depth > 128:
        raise CanonicalizationError("value nested too deeply (>128 levels) or cyclic")
    if value is None or isinstance(value, (bool, str)):
        return value
    if isinstance(value, Redacted):
        return {TAG: "redacted", "fp": value.fingerprint}
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise CanonicalizationError(f"non-finite float {value!r} has no canonical form")
        return value
    if isinstance(value, Decimal):
        if not value.is_finite():
            raise CanonicalizationError(f"non-finite Decimal {value!r} has no canonical form")
        return {TAG: "decimal", VALUE: str(value)}
    # datetime is a subclass of date, so it must be tested first.
    if isinstance(value, dt.datetime):
        return {TAG: "datetime", VALUE: value.isoformat()}
    if isinstance(value, dt.date):
        return {TAG: "date", VALUE: value.isoformat()}
    if isinstance(value, dt.time):
        return {TAG: "time", VALUE: value.isoformat()}
    if isinstance(value, uuid.UUID):
        return {TAG: "uuid", VALUE: str(value)}
    if isinstance(value, (bytes, bytearray, memoryview)):
        return {TAG: "bytes", VALUE: base64.b64encode(bytes(value)).decode("ascii")}
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise CanonicalizationError(
                    f"dict keys must be str, got {type(key).__name__} ({key!r})"
                )
            out[_escape_key(key)] = encode(item, _depth=_depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        return [encode(item, _depth=_depth + 1) for item in value]
    if isinstance(value, (set, frozenset)):
        items = [encode(item, _depth=_depth + 1) for item in value]
        items.sort(key=dumps_canonical)
        return {TAG: "set", VALUE: items}
    raise CanonicalizationError(f"cannot encode value of type {type(value).__name__}")


def decode(value: JsonValue) -> Any:
    """Inverse of :func:`encode` (sets come back as ``frozenset``)."""
    if isinstance(value, list):
        return [decode(item) for item in value]
    if isinstance(value, dict):
        if TAG in value and set(value) <= {TAG, VALUE, "fp"}:
            return _decode_tagged(value)
        return {_unescape_key(k): decode(v) for k, v in value.items()}
    return value


def _decode_tagged(value: dict) -> Any:
    tag, raw = value[TAG], value.get(VALUE)
    if tag == "decimal":
        return Decimal(raw)
    if tag == "datetime":
        return dt.datetime.fromisoformat(raw)
    if tag == "date":
        return dt.date.fromisoformat(raw)
    if tag == "time":
        return dt.time.fromisoformat(raw)
    if tag == "uuid":
        return uuid.UUID(raw)
    if tag == "bytes":
        return base64.b64decode(raw)
    if tag == "set":
        return frozenset(decode(item) for item in raw)
    if tag == "redacted":
        return Redacted(value["fp"])
    raise CanonicalizationError(f"unknown type tag {tag!r}")


class Redacted:
    """Placeholder returned by :func:`decode` for a redacted value."""

    __slots__ = ("fingerprint",)

    def __init__(self, fingerprint: str):
        self.fingerprint = fingerprint

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Redacted) and other.fingerprint == self.fingerprint

    def __hash__(self) -> int:
        return hash(self.fingerprint)

    def __repr__(self) -> str:
        return f"Redacted({self.fingerprint[:8]}…)"


def dumps_canonical(tree: JsonValue) -> str:
    """Serialise an already-encoded tree canonically (sorted keys, compact)."""
    try:
        return json.dumps(tree, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError) as exc:  # pragma: no cover - guarded by encode()
        raise CanonicalizationError(str(exc)) from exc


def canonical_json(value: Any) -> bytes:
    """Encode ``value`` and return its canonical UTF-8 bytes."""
    return dumps_canonical(encode(value)).encode("utf-8")
