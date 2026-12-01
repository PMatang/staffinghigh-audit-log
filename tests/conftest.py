import datetime as dt
import itertools
import uuid

import pytest

from tamperlog import AuditLog, DiffOptions, InMemoryStore, Keyring, SQLiteStore

KEY = bytes.fromhex("11" * 32)
REDACTION_KEY = bytes.fromhex("22" * 32)


class FixedClock:
    """Deterministic clock advancing one second per call."""

    def __init__(self):
        self._t = dt.datetime(2026, 12, 1, 9, 0, tzinfo=dt.timezone.utc)

    def __call__(self):
        self._t += dt.timedelta(seconds=1)
        return self._t


def seq_ids():
    counter = itertools.count(1)
    return lambda: uuid.UUID(int=next(counter))


@pytest.fixture(params=["memory", "sqlite"])
def store(request, tmp_path):
    if request.param == "memory":
        yield InMemoryStore()
    else:
        s = SQLiteStore(str(tmp_path / "audit.db"))
        yield s
        s.close()


@pytest.fixture
def keyring():
    return Keyring.single("k1", KEY)


@pytest.fixture
def log(store, keyring):
    return AuditLog(
        store, keyring, redaction_key=REDACTION_KEY, clock=FixedClock(), id_factory=seq_ids(),
        diff_options={"worker": DiffOptions(ignore=["updated_at"], redact=["ssn", "bank.account_number"],
                                            list_keys={"assignments": "id"})},
    )


def worker(**overrides):
    base = {
        "worker_id": "W-1", "name": "Asha", "ssn": "123-45-6789",
        "bank": {"account_number": "000111", "bank": "HDFC"},
        "assignments": [{"id": "A-1", "rate": 450}],
        "updated_at": "t0",
    }
    base.update(overrides)
    return base


@pytest.fixture
def populated(log):
    """Three records, several versions each."""
    for i in range(1, 4):
        w = worker(worker_id=f"W-{i}")
        log.record_change("worker", f"W-{i}", None, w, actor="hr")
        w2 = dict(w, name=f"Name {i}")
        log.record_change("worker", f"W-{i}", w, w2, actor="hr")
        w3 = dict(w2, assignments=[{"id": "A-1", "rate": 500}])
        log.record_change("worker", f"W-{i}", w2, w3, actor="payroll")
    return log
