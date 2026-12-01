import os
import subprocess
import sys
import threading

from tamperlog import AuditLog, Keyring, SQLiteStore
from tamperlog.cli import keyring_from_env, main

ROOT = os.path.dirname(os.path.dirname(__file__))
KEY_HEX = "ab" * 32


def _hammer(log, record_ids, writes_per_thread, threads):
    errors = []

    def work(tid):
        try:
            for i in range(writes_per_thread):
                rid = record_ids[(tid + i) % len(record_ids)]
                log.record_change("t", rid, {"v": -1}, {"v": tid * 1000 + i, "by": tid}, actor=f"w{tid}")
        except Exception as exc:  # pragma: no cover - surfaced by the assert
            errors.append(exc)

    ts = [threading.Thread(target=work, args=(t,)) for t in range(threads)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    return errors


def test_concurrent_writers_same_records_no_gaps(store, keyring):
    log = AuditLog(store, keyring, max_retries=50)
    errors = _hammer(log, record_ids=[1, 2], writes_per_thread=25, threads=8)
    assert not errors
    assert store.count() == 200
    report = log.verify_all()
    assert report.ok, str(report)
    assert sorted(len(log.history("t", r)) for r in (1, 2)) == [100, 100]


def test_concurrent_writers_separate_processes_sqlite(tmp_path):
    """Two OS processes appending to the same records in one SQLite file."""
    db = str(tmp_path / "mp.db")
    SQLiteStore(db).close()
    script = (
        "import sys; sys.path.insert(0, 'src');"
        "from tamperlog import AuditLog, Keyring, SQLiteStore;"
        f"log = AuditLog(SQLiteStore({db!r}), Keyring.single('k', bytes.fromhex('{KEY_HEX}')), max_retries=100);"
        "[log.record_change('t', i % 3, {'v': -1}, {'v': i, 'p': sys.argv[1]}, actor='p') for i in range(60)]"
    )
    procs = [subprocess.Popen([sys.executable, "-c", script, str(p)], cwd=ROOT) for p in range(2)]
    assert all(p.wait(timeout=120) == 0 for p in procs)
    with SQLiteStore(db) as s:
        log = AuditLog(s, Keyring.single("k", bytes.fromhex(KEY_HEX)))
        assert s.count() == 120 and log.verify_all().ok


def test_cli_verify_history_checkpoint(tmp_path, capsys, monkeypatch):
    db = str(tmp_path / "cli.db")
    with SQLiteStore(db) as s:
        log = AuditLog(s, Keyring.single("k1", bytes.fromhex(KEY_HEX)))
        log.record_change("worker", "W-9", None, {"name": "A"}, actor="hr")
        log.record_change("worker", "W-9", {"name": "A"}, {"name": "B"}, actor="hr")
    monkeypatch.setenv("TAMPERLOG_KEYS", f"k1:{KEY_HEX}")

    assert main(["checkpoint", "--db", db]) == 0
    assert "checkpoint #1" in capsys.readouterr().out
    assert main(["checkpoint", "--db", db]) == 0
    assert "nothing new" in capsys.readouterr().out
    assert main(["verify", "--db", db]) == 0
    assert capsys.readouterr().out.startswith("OK")
    assert main(["verify", "--db", db, "--json", "--shard", "0/2"]) == 0
    assert main(["history", "--db", db, "worker", "W-9"]) == 0
    assert "'A' -> 'B'" in capsys.readouterr().out

    monkeypatch.setenv("TAMPERLOG_KEYS", f"k1:{'cd' * 32}")  # wrong key => every seal fails
    assert main(["verify", "--db", db]) == 1
    assert "HASH_MISMATCH" in capsys.readouterr().out
    assert main(["verify", "--db", str(tmp_path / "missing.db")]) == 2


def test_keyring_from_env():
    kr = keyring_from_env({"TAMPERLOG_KEYS": f"old:{'11' * 32},new:{'22' * 32}", "TAMPERLOG_ACTIVE_KEY": "new"})
    assert kr.active == "new" and kr.has("old")
    assert keyring_from_env({}).active == "sha256"


def test_example_integration_runs():
    out = subprocess.run([sys.executable, "examples/payroll_integration.py"], cwd=ROOT,
                         capture_output=True, text=True, timeout=60, check=True).stdout
    assert "Verify (clean): OK" in out
    assert "TAMPERING DETECTED" in out and "HASH_MISMATCH" in out
    assert "123-45-6789" not in out  # SSN never printed from the audit trail
