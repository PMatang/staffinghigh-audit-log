"""Keys, MACs and Merkle roots."""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass, field
from typing import Iterable, Mapping

from .errors import UnknownKeyError, ValidationError

UNKEYED = "sha256"  # key_id used when the log runs without a secret key
GENESIS_PREFIX = b"tamperlog/v1/genesis\x00"
MIN_KEY_BYTES = 16


@dataclass(frozen=True)
class Keyring:
    """Named HMAC keys. ``active_key_id`` seals new entries; all keys verify.

    Keep old keys after rotation, or entries they sealed can no longer be verified.
    A keyring with no keys runs in *unkeyed* mode (plain SHA-256): this still
    detects accidental corruption and naive edits, but anyone with write access
    can recompute the chain, so use it only for development.
    """

    keys: Mapping[str, bytes] = field(default_factory=dict)
    active_key_id: str | None = None

    def __post_init__(self) -> None:
        for key_id, secret in self.keys.items():
            if not key_id or key_id == UNKEYED:
                raise ValidationError(f"invalid key id {key_id!r}")
            if not isinstance(secret, (bytes, bytearray)) or len(secret) < MIN_KEY_BYTES:
                raise ValidationError(f"key {key_id!r} must be at least {MIN_KEY_BYTES} bytes")
        if self.keys and self.active_key_id not in self.keys:
            raise ValidationError("active_key_id must name one of the keys")
        if not self.keys and self.active_key_id not in (None, UNKEYED):
            raise ValidationError("active_key_id given but keyring is empty")

    @classmethod
    def single(cls, key_id: str, secret: bytes) -> "Keyring":
        return cls({key_id: secret}, key_id)

    @classmethod
    def unkeyed(cls) -> "Keyring":
        return cls({}, None)

    @property
    def active(self) -> str:
        return self.active_key_id or UNKEYED

    def has(self, key_id: str) -> bool:
        return key_id == UNKEYED if not self.keys else key_id in self.keys

    def mac(self, key_id: str, message: bytes) -> str:
        if key_id == UNKEYED:
            if self.keys:
                # A keyed deployment must not accept unkeyed entries: an attacker could
                # forge them without the secret.
                raise UnknownKeyError(key_id)
            return hashlib.sha256(message).hexdigest()
        try:
            secret = self.keys[key_id]
        except KeyError:
            raise UnknownKeyError(key_id) from None
        return hmac.new(secret, message, hashlib.sha256).hexdigest()


def genesis_hash(stream_id: str) -> str:
    """Deterministic, stream-specific starting point of each chain."""
    return hashlib.sha256(GENESIS_PREFIX + stream_id.encode("utf-8")).hexdigest()


def constant_time_equal(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


def _h(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def merkle_root(leaves: Iterable[bytes]) -> str:
    """RFC 6962-style Merkle root (domain-separated leaves and nodes).

    An empty tree hashes to SHA256(b""). Odd nodes are promoted, not duplicated,
    which avoids the CVE-2012-2459 duplicate-leaf ambiguity.
    """
    level = [_h(b"\x00" + leaf) for leaf in leaves]
    if not level:
        return hashlib.sha256(b"").hexdigest()
    while len(level) > 1:
        nxt = [_h(b"\x01" + level[i] + level[i + 1]) for i in range(0, len(level) - 1, 2)]
        if len(level) % 2:
            nxt.append(level[-1])
        level = nxt
    return level[0].hex()
