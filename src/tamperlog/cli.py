"""Command line: verify a SQLite audit database, print a record's history, or checkpoint.

Keys are read from the environment, never from arguments (which leak into shell
history and process listings)::

    TAMPERLOG_KEYS='k1:<hex>,k0:<hex>' TAMPERLOG_ACTIVE_KEY=k1 \\
        python -m tamperlog verify --db audit.db [--json] [--shard 0/4]
"""

from __future__ import annotations

import argparse
import os
import sys

from .crypto import Keyring
from .errors import TamperlogError
from .log import AuditLog
from .store import SQLiteStore
from .verify import report_to_json


def keyring_from_env(environ=os.environ) -> Keyring:
    raw = environ.get("TAMPERLOG_KEYS", "").strip()
    if not raw:
        return Keyring.unkeyed()
    keys = {}
    for item in raw.split(","):
        key_id, _, hex_secret = item.strip().partition(":")
        try:
            keys[key_id] = bytes.fromhex(hex_secret)
        except ValueError:
            raise SystemExit(f"TAMPERLOG_KEYS: key {key_id!r} is not valid hex") from None
    active = environ.get("TAMPERLOG_ACTIVE_KEY") or next(iter(keys))
    return Keyring(keys, active)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="tamperlog", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    v = sub.add_parser("verify", help="verify every chain and the checkpoint chain")
    v.add_argument("--db", required=True)
    v.add_argument("--json", action="store_true", help="machine-readable output")
    v.add_argument("--shard", help="verify one shard, e.g. 0/4 (for parallel workers)")

    h = sub.add_parser("history", help="print a record's audit trail")
    h.add_argument("--db", required=True)
    h.add_argument("record_type")
    h.add_argument("record_id")

    c = sub.add_parser("checkpoint", help="seal heads written since the last checkpoint")
    c.add_argument("--db", required=True)

    args = parser.parse_args(argv)
    if not os.path.exists(args.db):
        print(f"error: database {args.db!r} not found", file=sys.stderr)
        return 2
    store = SQLiteStore(args.db)
    log = AuditLog(store, keyring_from_env())
    try:
        if args.command == "verify":
            shard = None
            if args.shard:
                i, n = (int(x) for x in args.shard.split("/"))
                shard = (i, n)
            report = log.verify_all(shard=shard)
            print(report_to_json(report) if args.json else report)
            return 0 if report.ok else 1
        if args.command == "history":
            for entry in log.history(args.record_type, args.record_id):
                print(entry.summary())
                for ch in entry.field_changes():
                    print(f"    {ch.path_str}: {ch.old!r} -> {ch.new!r}")
            return 0
        if args.command == "checkpoint":
            cp = log.create_checkpoint()
            print("nothing new to checkpoint" if cp is None else
                  f"checkpoint #{cp.seq}: {len(cp.heads)} streams, root {cp.merkle_root}, hash {cp.hash}")
            return 0
    except TamperlogError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    finally:
        store.close()
    return 2  # pragma: no cover


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
