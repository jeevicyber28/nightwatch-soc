import sqlite3
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from engine.correlator import CorrelationEngine  # noqa: E402
from engine.ingest import LogIngestor  # noqa: E402
from engine.sigma_compiler import compile_sigma_rule  # noqa: E402
from engine.soar import execute_soar_playbook  # noqa: E402


def _make_soar_db():
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    db.execute(
        "CREATE TABLE intel (indicator TEXT PRIMARY KEY, type TEXT, status TEXT, risk INTEGER, first_seen TEXT, last_seen TEXT, hits INTEGER, notes TEXT)"
    )
    db.execute(
        "CREATE TABLE alerts (id TEXT PRIMARY KEY, status TEXT, source_ip TEXT, destination TEXT, username TEXT)"
    )
    db.execute(
        "CREATE TABLE incidents (c1 TEXT, c2 TEXT, c3 TEXT, c4 TEXT, c5 TEXT, c6 TEXT, c7 TEXT, c8 TEXT, c9 TEXT, c10 TEXT, c11 TEXT, c12 TEXT, c13 TEXT, c14 TEXT)"
    )
    db.execute(
        "CREATE TABLE soar_audit (id TEXT PRIMARY KEY, timestamp TEXT, playbook_id TEXT, playbook_name TEXT, target TEXT, alert_id TEXT, actor TEXT, changes TEXT, prev_hash TEXT, entry_hash TEXT)"
    )

    def rows_fn(sql):
        return [dict(r) for r in db.execute(sql).fetchall()]

    return db, rows_fn


def test_log_ingestor_blocks_traversal_and_reads_utf8(tmp_path):
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    sample = log_dir / "auth.log"
    sample.write_bytes(b"line1\nline2-\xff\n")
    secret = tmp_path / "secret.txt"
    secret.write_text("TOP_SECRET", encoding="utf-8")

    ingestor = LogIngestor(str(log_dir))
    assert list(ingestor.fetch_logs("auth.log"))[0] == "line1\n"

    with pytest.raises(ValueError, match="escapes"):
        list(ingestor.fetch_logs("../secret.txt"))
    with pytest.raises(ValueError, match="escapes"):
        list(ingestor.fetch_logs(str(secret)))
    with pytest.raises(ValueError, match="Invalid"):
        list(ingestor.fetch_logs("auth.log\x00.txt"))


def test_soar_validates_ip_blocks_leading_dash_and_chains_by_rowid():
    db, rows_fn = _make_soar_db()
    with pytest.raises(ValueError, match="Invalid IP"):
        execute_soar_playbook("block_ip_perimeter", "999.999.999.999", db, rows_fn)
    with pytest.raises(ValueError, match="Invalid IP"):
        execute_soar_playbook("block_ip_perimeter", "-rf;whoami", db, rows_fn)

    r1 = execute_soar_playbook("block_ip_perimeter", "203.0.113.5", db, rows_fn)
    r2 = execute_soar_playbook("revoke_user_sessions", "--admin", db, rows_fn)
    assert r1["prev_hash"] == "GENESIS_0000000000000000"
    assert r2["prev_hash"] == r1["audit_hash"]
    assert r2["target"] == "admin"


def test_correlator_guards_invalid_thresholds_and_dedups_event_id():
    corr = CorrelationEngine()
    bad_alert = {
        "rule_id": "DET-BAD",
        "type": "threshold",
        "threshold_config": {"count": 0, "time_window": -10, "by_field": "src_ip"},
        "event": {"src_ip": "198.51.100.1"},
    }
    assert corr.process(bad_alert) is None
    assert corr.threshold_state == {}

    ev = {"event_id": "evt-1", "event_type": "authentication", "action": "failed", "src_ip": "198.51.100.9"}
    corr.process({"rule_id": "DET-AUTH-001", "type": "stateless", "event": ev})
    corr.process_event_sequence(ev)
    assert len(corr.recent_failures_by_ip["198.51.100.9"]) == 1


def test_sigma_escapes_like_wildcards_and_handles_unicode_port():
    rule = compile_sigma_rule(
        {
            "title": "Literal Percent Underscore",
            "detection": {
                "sel": {"message|contains": "100%_cpu", "DestinationPort": "²"},
                "condition": "sel",
            },
        }
    )
    assert "ESCAPE '\\'" in rule["sql_where"]
    assert "%100\\%\\_cpu%" in rule["sql_params"]
    assert -1 in rule["sql_params"]

    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE logs (message TEXT, port INTEGER)")
    conn.execute("INSERT INTO logs VALUES ('100%_cpu spike', -1), ('1000Xcpu spike', -1)")
    rows = conn.execute(f"SELECT message FROM logs WHERE {rule['sql_where']}", rule["sql_params"]).fetchall()
    assert rows == [("100%_cpu spike",)]
