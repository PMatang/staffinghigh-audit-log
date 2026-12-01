"""Exception hierarchy for tamperlog.

Every error raised deliberately by the library derives from ``TamperlogError`` so
callers can catch library failures with a single ``except`` clause.
"""


class TamperlogError(Exception):
    """Base class for all tamperlog errors."""


class CanonicalizationError(TamperlogError, ValueError):
    """A value cannot be encoded deterministically (NaN, non-str keys, unknown type...)."""


class DiffError(TamperlogError, ValueError):
    """A diff could not be computed (cyclic structure, excessive depth...)."""


class ValidationError(TamperlogError, ValueError):
    """Caller supplied invalid arguments (bad record type, empty actor...)."""


class ConcurrencyConflict(TamperlogError):
    """Another writer appended to the same stream first (seq already taken)."""

    def __init__(self, stream_id: str, seq: int):
        super().__init__(f"stream {stream_id!r}: seq {seq} already exists")
        self.stream_id = stream_id
        self.seq = seq


class UnknownKeyError(TamperlogError, KeyError):
    """An entry references a key id that is not present in the keyring."""


class StoreError(TamperlogError):
    """The storage backend failed in an unexpected way."""
