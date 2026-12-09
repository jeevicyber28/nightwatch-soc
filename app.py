from datetime import datetime, timedelta, timezone
import json
import os
import queue
import re
import sqlite3
import threading
import uuid

from flask import Flask, Response, jsonify, request, send_from_directory
from flask_cors import CORS

from engine.ai_engine import BehavioralAnomalyModel, MitreRagEngine, SocAiCopilot
from engine.collectors import collect_live_host_telemetry
from engine.graph import build_attack_graph
from engine.intel import enrich_indicator
from engine.normalize import EventNormalizer
from engine.parser import LogParser
from engine.pcap_analyzer import build_sample_attack_pcap, dissect_pcap_bytes
from engine.sigma_compiler import compile_sigma_rule, load_sigma_directory, sqlite_regexp
from engine.soar import PLAYBOOKS, execute_soar_playbook
from engine.ueba import compute_ueba_profiles, detect_ueba_drift

ROOT = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(ROOT, "soc.db")
SIGMA_DIR = os.path.join(ROOT, "detections", "sigma")
app = Flask(__name__, static_folder=os.path.join(ROOT, "dashboard"), static_url_path="")
CORS(app)
app.config["DB_PATH"] = os.getenv("NIGHTWATCH_DB", DB)

RULES = [
    ("DET-AUTH-001", "Brute Force", "HIGH", "T1110", "Brute Force", "5+ failed logins from one IP within 5 minutes"),
    ("DET-AUTH-002", "Account Compromise", "CRITICAL", "T1078", "Valid Accounts", "Failed login burst followed by successful authentication"),
    ("DET-NET-001", "Port Scan", "MEDIUM", "T1046", "Network Service Scanning", "Single source probes 8+ distinct destination ports within 2 minutes"),
    ("DET-END-001", "Suspicious PowerShell", "HIGH", "T1059.001", "PowerShell", "Obfuscated, Base64-encoded (-enc), or download-cradle PowerShell"),
    ("DET-WEB-001", "SQL Injection", "HIGH", "T1190", "Exploit Public-Facing Application", "SQL injection pattern detected in HTTP request"),
    ("DET-NET-002", "Suspicious IP", "HIGH", "T1071", "Application Layer Protocol", "Traffic matched against known malicious indicator / Tor exit"),
    ("DET-IAM-001", "Privilege Escalation", "CRITICAL", "T1068", "Exploitation for Privilege Escalation", "Unexpected administrative group/sudo escalation event"),
    ("DET-INS-001", "Insider Exfiltration Risk", "HIGH", "T1048", "Exfiltration Over Alternative Protocol", "Unauthorized access to payroll, blueprints, keys, or secrets paths"),
    ("DET-AUTH-003", "Impossible Travel", "HIGH", "T1078", "Valid Accounts", "Geographically impossible authentication sequence"),
    ("DET-ML-001", "ML Behavioral Anomaly", "HIGH", "T1027", "Obfuscated Files or Information", "Unsupervised IsolationForest multi-feature behavioral outlier"),
    ("DET-UEBA-001", "UEBA Entity Drift", "HIGH", "T1078", "Valid Accounts", "Stateful per-user behavioral outlier (unseen external IP + anomalous hour)"),
    ("SIGMA-CRED-001", "Sigma Credential Dumping", "CRITICAL", "T1003", "OS Credential Dumping", "Sigma rule matching procdump, comsvcs MiniDump, sekurlsa, or /etc/shadow"),
]

# Initialize AI/ML engines, Sigma rules, multi-format parser, and SSE stream broker
ML_MODEL = BehavioralAnomalyModel()
RAG_ENGINE = MitreRagEngine()
AI_COPILOT = SocAiCopilot(ML_MODEL, RAG_ENGINE)
LOG_PARSER = LogParser()
EVENT_NORMALIZER = EventNormalizer()
SIGMA_RULES = load_sigma_directory(SIGMA_DIR)

_SSE_LOCK = threading.Lock()
_SSE_SUBSCRIBERS: list[queue.Queue] = []


def _publish_sse(kind: str, payload: dict):
    msg = json.dumps({"type": kind, "ts": now(), **payload})
    with _SSE_LOCK:
        dead = []
        for q in _SSE_SUBSCRIBERS:
            try:
                q.put_nowait(msg)
            except queue.Full:
                dead.append(q)
        for dq in dead:
            _SSE_SUBSCRIBERS.remove(dq)


def connect():
    db_path = app.config.get("DB_PATH") or os.getenv("NIGHTWATCH_DB", DB)
    c = sqlite3.connect(db_path)
    c.row_factory = sqlite3.Row
    c.create_function("REGEXP", 2, sqlite_regexp)
    return c


def now():
    return datetime.now(timezone.utc).isoformat()


def _ensure_column(db, table: str, col: str, col_def: str):
    existing = {row[1] for row in db.execute(f"PRAGMA table_info({table})").fetchall()}
    if col not in existing:
        db.execute(f"ALTER TABLE {table} ADD COLUMN {col} {col_def}")


def init_db():
    db = connect()
    try:
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS events (
                id TEXT PRIMARY KEY,
                timestamp TEXT,
                source_ip TEXT,
                destination_ip TEXT,
                username TEXT,
                hostname TEXT,
                event_type TEXT,
                action TEXT,
                severity TEXT,
                message TEXT,
                raw TEXT,
                country TEXT,
                port INTEGER,
                ml_score INTEGER DEFAULT 0,
                ml_reasons TEXT DEFAULT '[]',
                source TEXT DEFAULT 'api'
            );
            CREATE TABLE IF NOT EXISTS alerts (
                id TEXT PRIMARY KEY,
                rule_id TEXT,
                detection_name TEXT,
                severity TEXT,
                timestamp TEXT,
                source_ip TEXT,
                destination TEXT,
                username TEXT,
                description TEXT,
                evidence TEXT,
                technique_id TEXT,
                technique_name TEXT,
                status TEXT DEFAULT 'New',
                event_id TEXT,
                ml_score INTEGER DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS incidents (
                id TEXT PRIMARY KEY,
                title TEXT,
                severity TEXT,
                status TEXT,
                detection_source TEXT,
                affected_host TEXT,
                source_ip TEXT,
                timeline TEXT,
                evidence TEXT,
                notes TEXT,
                response_actions TEXT,
                resolution TEXT,
                created_at TEXT,
                updated_at TEXT
            );
            CREATE TABLE IF NOT EXISTS rules (
                id TEXT PRIMARY KEY,
                name TEXT,
                severity TEXT,
                technique_id TEXT,
                technique_name TEXT,
                description TEXT,
                enabled INTEGER DEFAULT 1,
                threshold INTEGER DEFAULT 5,
                window_seconds INTEGER DEFAULT 300
            );
            CREATE TABLE IF NOT EXISTS intel (
                indicator TEXT PRIMARY KEY,
                type TEXT,
                reputation TEXT,
                risk_score INTEGER,
                first_seen TEXT,
                last_seen TEXT,
                related_alerts INTEGER,
                context TEXT
            );
            CREATE TABLE IF NOT EXISTS soar_audit (
                id TEXT PRIMARY KEY,
                timestamp TEXT,
                playbook_id TEXT,
                playbook_name TEXT,
                target TEXT,
                alert_id TEXT,
                actor TEXT,
                changes TEXT,
                prev_hash TEXT,
                entry_hash TEXT
            );
            """
        )
        _ensure_column(db, "events", "ml_score", "INTEGER DEFAULT 0")
        _ensure_column(db, "events", "ml_reasons", "TEXT DEFAULT '[]'")
        _ensure_column(db, "events", "source", "TEXT DEFAULT 'api'")
        _ensure_column(db, "alerts", "ml_score", "INTEGER DEFAULT 0")

        for rule in RULES:
            db.execute("INSERT OR IGNORE INTO rules VALUES (?,?,?,?,?,?,1,5,300)", rule)

        if db.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0:
            seed(db)
        db.commit()

        all_events = [dict(r) for r in db.execute("SELECT * FROM events LIMIT 300").fetchall()]
        ML_MODEL.fit(all_events)
    finally:
        db.close()


def seed(db):
    base = datetime.now(timezone.utc)
    samples = [
        ("198.51.100.19", "10.24.1.10", "j.smith", "WS-042", "authentication", "failed", "HIGH", "Failed SSH login for j.smith from untrusted network", "US", 22, 68),
        ("198.51.100.19", "10.24.1.10", "j.smith", "WS-042", "authentication", "success", "MEDIUM", "Successful login after repeated failures", "US", 22, 74),
        ("185.220.101.4", "10.24.1.21", "unknown", "WEB-01", "web_request", "blocked", "HIGH", "GET /search?q=1 UNION SELECT password FROM users", "RU", 443, 86),
        ("198.51.100.19", "10.24.1.21", "j.smith", "WEB-01", "network_connection", "connection", "MEDIUM", "Connection to suspicious external indicator", "RU", 443, 52),
        ("10.24.5.77", "10.24.1.15", "a.chen", "ENG-LT-07", "process_execution", "started", "HIGH", "powershell.exe -enc SQBFAFgA... download cradle", "US", None, 91),
        ("10.24.6.44", "10.24.1.30", "svc-backup", "SRV-DB-02", "privilege_change", "granted", "CRITICAL", "User granted local administrator privileges", "US", None, 83),
    ]
    ids = []
    for i, s in enumerate(samples):
        ts = (base - timedelta(minutes=i * 18)).isoformat()
        eid = "evt-" + uuid.uuid4().hex[:10]
        ids.append(eid)
        db.execute(
            "INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (eid, ts, *s[:8], json.dumps({"source": "baseline_seed"}), s[8], s[9], s[10], json.dumps(["Seed baseline telemetry"]), "seed"),
        )
    alert_rows = [
        ("ALT-2401", "DET-AUTH-002", "Account Compromise", "CRITICAL", base - timedelta(minutes=12), "198.51.100.19", "WS-042", "j.smith", "Multiple failed logins followed by a successful authentication", "Failed x7 -> success within 4 minutes", "T1078", "Valid Accounts", "New", ids[1], 74),
        ("ALT-2402", "DET-WEB-001", "SQL Injection", "HIGH", base - timedelta(minutes=34), "185.220.101.4", "WEB-01", "unknown", "SQL injection payload detected in web request", "UNION SELECT password FROM users", "T1190", "Exploit Public-Facing Application", "Investigating", ids[2], 86),
        ("ALT-2403", "DET-END-001", "Suspicious PowerShell", "HIGH", base - timedelta(minutes=62), "10.24.5.77", "ENG-LT-07", "a.chen", "Encoded PowerShell download cradle observed", "powershell.exe -enc SQBFAFgA...", "T1059.001", "PowerShell", "New", ids[4], 91),
        ("ALT-2404", "DET-IAM-001", "Privilege Escalation", "CRITICAL", base - timedelta(minutes=88), "10.24.6.44", "SRV-DB-02", "svc-backup", "Unexpected administrative privilege grant", "local administrator membership change", "T1068", "Exploitation for Privilege Escalation", "New", ids[5], 83),
    ]
    for a in alert_rows:
        db.execute(
            "INSERT INTO alerts VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (a[0], a[1], a[2], a[3], a[4].isoformat(), *a[5:]),
        )
    db.execute(
        "INSERT INTO incidents VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            "INC-2026-0042",
            "Account compromise — j.smith",
            "CRITICAL",
            "Investigating",
            "Account Compromise",
            "WS-042",
            "198.51.100.19",
            json.dumps(
                [
                    {"time": (base - timedelta(minutes=20)).isoformat(), "label": "Attack detected"},
                    {"time": (base - timedelta(minutes=12)).isoformat(), "label": "Alert generated"},
                    {"time": base.isoformat(), "label": "Investigation"},
                ]
            ),
            "Failed authentication burst and successful login from external network.",
            "Validate user activity and review endpoint telemetry.",
            "Session revoked; endpoint isolated pending triage.",
            "",
            base.isoformat(),
            base.isoformat(),
        ),
    )
    db.executemany(
        "INSERT OR REPLACE INTO intel VALUES (?,?,?,?,?,?,?,?)",
        [
            ("185.220.101.4", "IP", "Malicious", 96, "2025-11-04", "2026-09-01", 3, "Tor exit node; web exploitation activity"),
            ("198.51.100.19", "IP", "Suspicious", 72, "2026-08-25", "2026-09-01", 1, "Unusual external source targeting privileged user"),
            ("evil-update.example", "Domain", "Malicious", 89, "2026-02-12", "2026-08-30", 2, "Credential phishing infrastructure"),
        ],
    )


def rows(sql, args=()):
    db = connect()
    try:
        return [dict(r) for r in db.execute(sql, args).fetchall()]
    finally:
        db.close()


def _rule_enabled(rule_id: str) -> tuple[bool, int, int]:
    res = rows("SELECT enabled, threshold, window_seconds FROM rules WHERE id=?", (rule_id,))
    if not res:
        return True, 5, 300
    r = res[0]
    return bool(r["enabled"]), int(r["threshold"] or 5), int(r["window_seconds"] or 300)


def event_from_payload(p):
    return {
        "id": "evt-" + uuid.uuid4().hex[:10],
        "timestamp": p.get("timestamp", now()),
        "source_ip": p.get("source_ip") or p.get("src_ip") or p.get("ip", "unknown"),
        "destination_ip": p.get("destination_ip", "10.24.1.10"),
        "username": p.get("username") or p.get("user", "unknown"),
        "hostname": p.get("hostname") or p.get("host", "unknown"),
        "event_type": p.get("event_type", "security_event"),
        "action": p.get("action", "observed"),
        "severity": p.get("severity", "MEDIUM"),
        "message": p.get("message", "Normalized security event"),
        "raw": json.dumps(p),
        "country": p.get("country", "US"),
        "port": p.get("port"),
        "source": p.get("collector") or p.get("source") or "api",
    }


def detect(e, ml_eval: dict | None = None):
    text = str(e.get("message") or "").lower()
    matches = []
    cutoff_5m = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
    cutoff_2m = (datetime.now(timezone.utc) - timedelta(minutes=2)).isoformat()

    en_auth, thr_auth, win_auth = _rule_enabled("DET-AUTH-001")
    if en_auth and e["event_type"] == "authentication" and e["action"] in ("failed", "failure"):
        cut = (datetime.now(timezone.utc) - timedelta(seconds=win_auth)).isoformat()
        recent = rows(
            "SELECT id FROM events WHERE source_ip=? AND event_type='authentication' "
            "AND action IN ('failed','failure') AND timestamp >= ? ORDER BY timestamp DESC",
            (e["source_ip"], cut),
        )
        if len(recent) >= thr_auth:
            matches.append(("DET-AUTH-001", "Brute Force", "HIGH", "T1110", "Brute Force", f"{thr_auth}+ failed login attempts in {win_auth}s window."))

    en_comp, _, _ = _rule_enabled("DET-AUTH-002")
    if en_comp and e["event_type"] == "authentication" and e["action"] in ("success", "accepted"):
        prior = rows(
            "SELECT id FROM events WHERE source_ip=? AND event_type='authentication' "
            "AND action IN ('failed','failure') AND timestamp >= ? ORDER BY timestamp DESC LIMIT 5",
            (e["source_ip"], cutoff_5m),
        )
        if len(prior) >= 3:
            matches.append(("DET-AUTH-002", "Account Compromise", "CRITICAL", "T1078", "Valid Accounts", "Failed login burst followed by a successful authentication."))

    en_scan, _, _ = _rule_enabled("DET-NET-001")
    if en_scan and e.get("port") is not None and e["source_ip"] != "unknown":
        ports = rows(
            "SELECT DISTINCT port FROM events WHERE source_ip=? AND port IS NOT NULL AND timestamp >= ?",
            (e["source_ip"], cutoff_2m),
        )
        if len(ports) >= 8:
            matches.append(("DET-NET-001", "Port Scan", "MEDIUM", "T1046", "Network Service Scanning", "One source touched 8+ distinct destination ports within 2 minutes."))

    en_sqli, _, _ = _rule_enabled("DET-WEB-001")
    if en_sqli and e["event_type"] in ("web_request", "web_traffic") and re.search(
        r"(?:\bunion\s+select\b|\bor\s+1\s*=\s*1\b|\bdrop\s+table\b|;\s*--|\s--(?:\s|$))", text
    ):
        matches.append(("DET-WEB-001", "SQL Injection", "HIGH", "T1190", "Exploit Public-Facing Application", "SQL injection pattern detected in request."))

    en_ps, _, _ = _rule_enabled("DET-END-001")
    if en_ps and e["event_type"] == "process_execution" and (
        "powershell" in text and ("-enc" in text or "download" in text or "invoke-" in text or "iex" in text)
    ):
        matches.append(("DET-END-001", "Suspicious PowerShell", "HIGH", "T1059.001", "PowerShell", "Encoded or download-oriented PowerShell command detected."))

    en_priv, _, _ = _rule_enabled("DET-IAM-001")
    if en_priv and (
        (e["event_type"] == "privilege_change" and e["action"] in ("granted", "added", "sudo"))
        or ("localgroup administrators" in text or "usermod -ag sudo" in text)
    ):
        matches.append(("DET-IAM-001", "Privilege Escalation", "CRITICAL", "T1068", "Exploitation for Privilege Escalation", "Administrative privilege change requires review."))

    en_ins, _, _ = _rule_enabled("DET-INS-001")
    if en_ins and re.search(r"(/hr/payroll|/eng/blueprints|/admin/keys|/etc/shadow|/etc/passwd|mimikatz)", text):
        matches.append(("DET-INS-001", "Insider Exfiltration Risk", "HIGH", "T1048", "Exfiltration Over Alternative Protocol", "Sensitive internal resource or credential path accessed."))

    # Compiled Sigma Credential Dumping rule (avoid overlapping DET-INS-001 on /etc/shadow)
    en_cred, _, _ = _rule_enabled("SIGMA-CRED-001")
    if en_cred and not matches:
        for sr in SIGMA_RULES:
            if sr["id"] == "SIGMA-CRED-001" and sr["matcher"](e):
                matches.append((sr["id"], sr["title"], sr["severity"], sr["mitre"]["technique"], "OS Credential Dumping", sr["description"]))

    en_ioc, _, _ = _rule_enabled("DET-NET-002")
    if en_ioc and e["source_ip"] not in ("unknown", "127.0.0.1"):
        mal = rows(
            "SELECT indicator FROM intel WHERE indicator=? AND (reputation='Malicious' OR reputation='Blocked (SOAR)' OR risk_score>=85) LIMIT 1",
            (e["source_ip"],),
        )
        if (mal or e["source_ip"] in ("185.220.101.4", "45.155.205.233")) and not matches:
            matches.append(("DET-NET-002", "Suspicious IP", "HIGH", "T1071", "Application Layer Protocol", "Connection to a known malicious threat intelligence indicator."))

    # Stateful UEBA Entity Drift
    en_ueba, _, _ = _rule_enabled("DET-UEBA-001")
    if en_ueba and not matches:
        drift_reason = detect_ueba_drift(e, rows)
        if drift_reason:
            matches.append(("DET-UEBA-001", "UEBA Entity Drift", "HIGH", "T1078", "Valid Accounts", drift_reason))

    # Unsupervised IsolationForest Zero-Day / Outlier Detection (fires when static/UEBA rules did not trigger)
    en_ml, _, _ = _rule_enabled("DET-ML-001")
    if en_ml and ml_eval and ml_eval.get("score", 0) >= 78 and not matches:
        reasons_txt = "; ".join(ml_eval.get("reasons") or [])
        matches.append(
            (
                "DET-ML-001",
                "ML Behavioral Anomaly",
                "HIGH" if ml_eval["score"] >= 86 else "MEDIUM",
                "T1027",
                "Obfuscated Files or Information",
                f"IsolationForest outlier (Score {ml_eval['score']}/100): {reasons_txt}",
            )
        )

    return matches


def insert_event(p):
    e = event_from_payload(p)
    recent_cnt_row = rows(
        "SELECT COUNT(*) AS cnt FROM events WHERE source_ip=? AND timestamp >= ?",
        (e["source_ip"], (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()),
    )
    recent_src_count = (recent_cnt_row[0]["cnt"] if recent_cnt_row else 0) + 1
    ml_eval = ML_MODEL.score_event(e, recent_src_count=recent_src_count)
    ml_score = ml_eval["score"]
    ml_reasons_json = json.dumps(ml_eval["reasons"])

    db = connect()
    try:
        db.execute(
            "INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                e["id"],
                e["timestamp"],
                e["source_ip"],
                e["destination_ip"],
                e["username"],
                e["hostname"],
                e["event_type"],
                e["action"],
                e["severity"],
                e["message"],
                e["raw"],
                e["country"],
                e["port"],
                ml_score,
                ml_reasons_json,
                e["source"],
            ),
        )
        db.commit()
    finally:
        db.close()

    e["ml_score"] = ml_score
    e["ml_reasons"] = ml_eval["reasons"]
    _publish_sse("event", {"id": e["id"], "event_type": e["event_type"], "source_ip": e["source_ip"], "ml_score": ml_score})

    alerts = []
    matched = detect(e, ml_eval=ml_eval)
    if matched:
        db = connect()
        try:
            for rid, name, sev, tid, tname, desc in matched:
                aid = "ALT-" + uuid.uuid4().hex[:8].upper()
                db.execute(
                    "INSERT INTO alerts VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (aid, rid, name, sev, e["timestamp"], e["source_ip"], e["hostname"], e["username"], desc, e["message"], tid, tname, "New", e["id"], ml_score),
                )
                alerts.append(aid)
                _publish_sse("alert", {"id": aid, "detection_name": name, "severity": sev, "source_ip": e["source_ip"], "ml_score": ml_score})
            db.commit()
        finally:
            db.close()
    return e, alerts


@app.route("/")
def index():
    if os.path.exists(os.path.join(ROOT, "index.html")):
        return send_from_directory(ROOT, "index.html")
    return send_from_directory(app.static_folder, "index.html")


@app.get("/api/stream")
def sse_stream():
    """Real-time Server-Sent Events stream for live events, alerts, and SOAR actions."""
    q = queue.Queue(maxsize=64)
    with _SSE_LOCK:
        _SSE_SUBSCRIBERS.append(q)

    def gen():
        try:
            yield f"data: {json.dumps({'type': 'connected', 'ts': now()})}\n\n"
            while True:
                try:
                    msg = q.get(timeout=15)
                    yield f"data: {msg}\n\n"
                except queue.Empty:
                    yield ": keepalive\n\n"
        finally:
            with _SSE_LOCK:
                if q in _SSE_SUBSCRIBERS:
                    _SSE_SUBSCRIBERS.remove(q)

    return Response(gen(), mimetype="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.get("/api/summary")
def summary():
    a = rows("SELECT * FROM alerts")
    e = rows("SELECT * FROM events")
    inc = rows("SELECT * FROM incidents")

    bysev = {s: sum(x["severity"] == s for x in a) for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]}
    attack_counts = {}
    for x in a:
        attack_counts[x["detection_name"]] = attack_counts.get(x["detection_name"], 0) + 1
    top_attacks = sorted(
        [{"name": k, "count": v} for k, v in attack_counts.items()],
        key=lambda item: item["count"],
        reverse=True,
    )[:6]

    now_dt = datetime.now(timezone.utc)
    buckets = []
    for slot in range(5, -1, -1):
        end_dt = now_dt - timedelta(minutes=slot * 30)
        start_dt = end_dt - timedelta(minutes=30)
        lbl = end_dt.strftime("%H:%M")
        cnt = 0
        for row in a:
            ts = str(row.get("timestamp") or "")
            if start_dt.isoformat() <= ts <= end_dt.isoformat():
                cnt += 1
        buckets.append({"label": lbl, "count": cnt})

    ml_scores = [int(x.get("ml_score") or 0) for x in e]
    anomalous_cnt = sum(1 for s in ml_scores if s >= 70)
    hosts_set = {x["hostname"] for x in e if x.get("hostname") and x["hostname"] != "unknown"}

    return jsonify(
        {
            "events": len(e),
            "alerts": len(a),
            "open_alerts": sum(1 for x in a if x.get("status") not in ("Resolved", "False Positive")),
            "critical": bysev["CRITICAL"],
            "high": bysev["HIGH"],
            "incidents": sum(1 for x in inc if x["status"] not in ("Resolved", "Closed")),
            "hosts": len(hosts_set),
            "anomalous_events": anomalous_cnt,
            "avg_ml_score": round(sum(ml_scores) / max(len(ml_scores), 1), 1),
            "by_severity": bysev,
            "attack_types": top_attacks,
            "trend": buckets,
        }
    )


@app.get("/api/alerts")
def alerts():
    return jsonify(rows("SELECT * FROM alerts ORDER BY timestamp DESC"))


@app.patch("/api/alerts/<aid>")
def alert_update(aid):
    payload = request.get_json(silent=True) or {}
    status = payload.get("status")
    if status not in ["New", "Investigating", "Resolved", "False Positive"]:
        return jsonify({"error": "Invalid status"}), 400
    db = connect()
    try:
        cur = db.execute("UPDATE alerts SET status=? WHERE id=?", (status, aid))
        db.commit()
        if cur.rowcount == 0:
            return jsonify({"error": "Alert not found"}), 404
    finally:
        db.close()
    return jsonify({"ok": True})


@app.get("/api/events")
def events():
    q = request.args.get("q", "%")
    args = []
    where = []
    for col in ["source_ip", "username", "hostname", "event_type", "severity"]:
        if request.args.get(col):
            where.append(f"{col} LIKE ?")
            args.append("%" + request.args[col] + "%")
    if q != "%":
        where.append("(message LIKE ? OR source_ip LIKE ? OR username LIKE ? OR hostname LIKE ?)")
        args += ["%" + q + "%"] * 4
    return jsonify(
        rows(
            "SELECT * FROM events"
            + ((" WHERE " + " AND ".join(where)) if where else "")
            + " ORDER BY timestamp DESC LIMIT 120",
            args,
        )
    )


@app.post("/api/events")
def ingest():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "JSON object payload required"}), 400
    e, a = insert_event(payload)
    return jsonify({"event": e, "alerts": a}), 201


@app.post("/api/ingest/raw")
def ingest_raw():
    logs_text = ""
    if request.files.get("file"):
        logs_text = request.files["file"].read().decode("utf-8", errors="replace")
    else:
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict) or not isinstance(payload.get("logs"), str):
            return jsonify({"error": "Provide JSON {logs: '...'} or multipart file upload"}), 400
        logs_text = payload["logs"]

    ingested = 0
    created_alerts = []
    processed_events = []
    for line in logs_text.splitlines():
        if not line.strip():
            continue
        src_type, parsed = LOG_PARSER.parse_auto(line)
        norm = EVENT_NORMALIZER.normalize(parsed, src_type) if src_type else None
        if not norm:
            continue
        norm["collector"] = f"raw_{src_type}"
        ev, al = insert_event(norm)
        ingested += 1
        processed_events.append({"id": ev["id"], "event_type": ev["event_type"], "ml_score": ev["ml_score"], "alerts": al})
        created_alerts.extend(al)

    return jsonify(
        {
            "ingested": ingested,
            "alerts_triggered": len(created_alerts),
            "alert_ids": created_alerts,
            "events": processed_events[:25],
        }
    ), 201


@app.post("/api/collect/host")
def collect_host():
    snap = collect_live_host_telemetry()
    ingested_ids = []
    triggered_alerts = []
    for ev_payload in snap["events"]:
        ev, al = insert_event(ev_payload)
        ingested_ids.append(ev["id"])
        triggered_alerts.extend(al)

    return jsonify(
        {
            "hostname": snap["hostname"],
            "os": snap["os"],
            "cpu_percent": snap["cpu_percent"],
            "memory_percent": snap["memory_percent"],
            "total_processes_scanned": snap["total_processes_scanned"],
            "events_ingested": len(ingested_ids),
            "alerts_triggered": len(triggered_alerts),
            "alert_ids": triggered_alerts,
        }
    ), 201


@app.get("/api/pcap/sample")
def pcap_sample_download():
    raw = build_sample_attack_pcap()
    return Response(
        raw,
        mimetype="application/vnd.tcpdump.pcap",
        headers={"Content-Disposition": "attachment; filename=nightwatch-attack-sample.pcap"},
    )


@app.post("/api/pcap/analyze")
def pcap_analyze():
    """Dissect binary .pcap wire traffic, run DNS tunneling & port scan heuristics + IsolationForest ML."""
    raw_bytes = None
    if request.files.get("file"):
        raw_bytes = request.files["file"].read()
    else:
        p = request.get_json(silent=True) or {}
        if p.get("sample"):
            raw_bytes = build_sample_attack_pcap()

    if not raw_bytes:
        return jsonify({"error": "Upload a .pcap file or pass {sample: true}"}), 400

    try:
        parsed = dissect_pcap_bytes(raw_bytes)
    except ValueError as err:
        return jsonify({"error": str(err)}), 400

    triggered_alerts = []
    for ev_payload in parsed["events"]:
        _, al = insert_event(ev_payload)
        triggered_alerts.extend(al)

    return jsonify(
        {
            "pcap_version": parsed["pcap_version"],
            "packet_count": parsed["packet_count"],
            "protocol_breakdown": parsed["protocol_breakdown"],
            "findings": parsed["findings"],
            "packets": parsed["packets"],
            "events_ingested": len(parsed["events"]),
            "alerts_triggered": len(triggered_alerts),
            "alert_ids": triggered_alerts,
        }
    ), 201


@app.get("/api/sigma/rules")
def sigma_rules_list():
    return jsonify(
        [
            {
                "id": r["id"],
                "title": r["title"],
                "severity": r["severity"],
                "mitre": r["mitre"],
                "condition": r["condition"],
                "sql_where": r["sql_where"],
                "sql_params": r["sql_params"],
                "raw_yaml": r.get("raw_yaml", ""),
            }
            for r in SIGMA_RULES
        ]
    )


@app.post("/api/sigma/compile")
def sigma_compile_and_hunt():
    """Compile arbitrary Sigma YAML into SQLite parameterized WHERE + AST matcher, and optionally run live Threat Hunt."""
    p = request.get_json(silent=True) or {}
    raw_yaml = (p.get("yaml") or "").strip()
    if not raw_yaml:
        return jsonify({"error": "Sigma YAML text is required"}), 400
    try:
        compiled = compile_sigma_rule(raw_yaml)
    except Exception as exc:
        return jsonify({"error": f"Sigma compile error: {exc}"}), 400

    matches = []
    if p.get("execute", True):
        sql = f"SELECT id, timestamp, event_type, action, source_ip, username, hostname, message, port, ml_score FROM events WHERE {compiled['sql_where']} ORDER BY timestamp DESC LIMIT 50"
        matches = rows(sql, tuple(compiled["sql_params"]))

    return jsonify(
        {
            "id": compiled["id"],
            "title": compiled["title"],
            "severity": compiled["severity"],
            "mitre": compiled["mitre"],
            "sql_where": compiled["sql_where"],
            "sql_params": compiled["sql_params"],
            "match_count": len(matches),
            "matches": matches,
        }
    )


@app.get("/api/ueba/entities")
def ueba_entities():
    return jsonify(compute_ueba_profiles(rows))


@app.get("/api/graph")
def attack_graph():
    return jsonify(build_attack_graph(rows))


@app.get("/api/soar/playbooks")
def soar_playbooks_list():
    return jsonify(PLAYBOOKS)


@app.get("/api/soar/audit")
def soar_audit_list():
    return jsonify(rows("SELECT * FROM soar_audit ORDER BY timestamp DESC LIMIT 50"))


@app.post("/api/soar/execute")
def soar_execute():
    p = request.get_json(silent=True) or {}
    pb_id = p.get("playbook_id")
    target = p.get("target") or ""
    alert_id = p.get("alert_id") or ""
    if not pb_id:
        return jsonify({"error": "playbook_id is required"}), 400

    db = connect()
    try:
        res = execute_soar_playbook(pb_id, target, db, rows, alert_id=alert_id)
    except ValueError as err:
        return jsonify({"error": str(err)}), 400
    finally:
        db.close()

    _publish_sse("soar", {"action_id": res["action_id"], "playbook_id": pb_id, "target": res["target"]})
    return jsonify(res), 201


@app.get("/api/hosts")
def hosts_inventory():
    ev_rows = rows(
        "SELECT hostname, COUNT(*) AS event_count, MAX(timestamp) AS last_seen, "
        "MAX(COALESCE(ml_score, 0)) AS max_ml_score "
        "FROM events WHERE hostname IS NOT NULL AND hostname != 'unknown' GROUP BY hostname"
    )
    alert_rows = rows(
        "SELECT destination AS hostname, COUNT(*) AS alert_count, "
        "SUM(CASE WHEN severity='CRITICAL' THEN 1 ELSE 0 END) AS critical_alerts, "
        "SUM(CASE WHEN severity='HIGH' THEN 1 ELSE 0 END) AS high_alerts "
        "FROM alerts WHERE status NOT IN ('Resolved', 'False Positive') GROUP BY destination"
    )
    alert_map = {r["hostname"]: r for r in alert_rows}
    out = []
    for h in ev_rows:
        a = alert_map.get(h["hostname"], {})
        crit = int(a.get("critical_alerts") or 0)
        high = int(a.get("high_alerts") or 0)
        ml_max = int(h.get("max_ml_score") or 0)
        risk = min(100, max(ml_max, crit * 35 + high * 20 + min(25, h["event_count"] * 2)))
        out.append(
            {
                "hostname": h["hostname"],
                "event_count": h["event_count"],
                "active_alerts": int(a.get("alert_count") or 0),
                "critical_alerts": crit,
                "max_ml_score": ml_max,
                "risk_score": risk,
                "status": "Isolated / Critical" if crit > 0 else ("Investigate" if risk >= 65 else "Monitored"),
                "last_seen": h["last_seen"],
            }
        )
    out.sort(key=lambda x: x["risk_score"], reverse=True)
    return jsonify(out)


@app.get("/api/incidents")
def incidents():
    return jsonify(rows("SELECT * FROM incidents ORDER BY updated_at DESC"))


@app.post("/api/incidents")
def create_incident():
    p = request.get_json(silent=True) or {}
    iid = "INC-" + datetime.now(timezone.utc).strftime("%Y") + "-" + uuid.uuid4().hex[:4].upper()
    ts = now()
    db = connect()
    try:
        db.execute(
            "INSERT INTO incidents VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                iid,
                p.get("title", "Untitled incident"),
                p.get("severity", "MEDIUM"),
                p.get("status", "Open"),
                p.get("detection_source", "Analyst created"),
                p.get("affected_host", "Unknown"),
                p.get("source_ip", "Unknown"),
                json.dumps([{"time": ts, "label": "Investigation opened"}]),
                p.get("evidence", ""),
                p.get("notes", ""),
                p.get("response_actions", ""),
                p.get("resolution", ""),
                ts,
                ts,
            ),
        )
        db.commit()
    finally:
        db.close()
    return jsonify({"id": iid}), 201


@app.patch("/api/incidents/<iid>")
def incident_update(iid):
    p = request.get_json(silent=True) or {}
    allowed = {"status", "notes", "response_actions", "resolution"}
    sets = []
    args = []
    for k in allowed:
        if k in p:
            sets.append(k + "=?")
            args.append(p[k])
    if not sets:
        return jsonify({"error": "No changes"}), 400
    sets.append("updated_at=?")
    args += [now(), iid]
    db = connect()
    try:
        cur = db.execute("UPDATE incidents SET " + ",".join(sets) + " WHERE id=?", args)
        db.commit()
        if cur.rowcount == 0:
            return jsonify({"error": "Incident not found"}), 404
    finally:
        db.close()
    return jsonify({"ok": True})


@app.get("/api/rules")
def rules():
    return jsonify(rows("SELECT * FROM rules ORDER BY severity DESC,name"))


@app.patch("/api/rules/<rid>")
def rule_update(rid):
    p = request.get_json(silent=True) or {}
    sets = []
    args = []
    if "enabled" in p:
        sets.append("enabled=?")
        args.append(1 if p["enabled"] else 0)
    if "threshold" in p:
        sets.append("threshold=?")
        args.append(max(1, int(p["threshold"])))
    if not sets:
        return jsonify({"error": "Provide enabled or threshold"}), 400
    args.append(rid)
    db = connect()
    try:
        cur = db.execute("UPDATE rules SET " + ",".join(sets) + " WHERE id=?", args)
        db.commit()
        if cur.rowcount == 0:
            return jsonify({"error": "Rule not found"}), 404
    finally:
        db.close()
    return jsonify({"ok": True})


@app.get("/api/intel")
def intel():
    q = request.args.get("q", "")
    return jsonify(
        rows(
            "SELECT * FROM intel WHERE indicator LIKE ? OR type LIKE ? OR context LIKE ? ORDER BY risk_score DESC",
            ("%" + q + "%", "%" + q + "%", "%" + q + "%"),
        )
    )


@app.post("/api/intel/enrich")
def intel_enrich():
    p = request.get_json(silent=True) or {}
    indicator = (p.get("indicator") or "").strip()
    if not indicator:
        return jsonify({"error": "indicator is required"}), 400
    allow_net = bool(p.get("allow_network", True))
    enriched = enrich_indicator(indicator, allow_network=allow_net)
    related_cnt = rows("SELECT COUNT(*) AS cnt FROM alerts WHERE source_ip=?", (indicator,))
    rel = related_cnt[0]["cnt"] if related_cnt else 0
    enriched["related_alerts"] = rel

    db = connect()
    try:
        db.execute(
            "INSERT OR REPLACE INTO intel VALUES (?,?,?,?,?,?,?,?)",
            (
                enriched["indicator"],
                enriched["type"],
                enriched["reputation"],
                enriched["risk_score"],
                enriched["first_seen"],
                enriched["last_seen"],
                rel,
                enriched["context"],
            ),
        )
        db.commit()
    finally:
        db.close()
    return jsonify(enriched)


@app.get("/api/mitre")
def mitre():
    return jsonify(
        rows(
            "SELECT technique_id, technique_name, COUNT(*) detection_count, GROUP_CONCAT(id) related_alerts "
            "FROM alerts GROUP BY technique_id, technique_name ORDER BY detection_count DESC"
        )
    )


@app.get("/api/ai/status")
def ai_status():
    st = AI_COPILOT.detect_backends()
    st["sigma_rules_loaded"] = len(SIGMA_RULES)
    return jsonify(st)


@app.post("/api/ai/retrain")
def ai_retrain():
    ev = rows("SELECT * FROM events LIMIT 500")
    ML_MODEL.fit(ev)
    return jsonify({"ok": True, "trained_samples": ML_MODEL.trained_samples})


@app.post("/api/ai/triage")
def ai_triage():
    p = request.get_json(silent=True) or {}
    aid = p.get("alert_id")
    if not aid:
        return jsonify({"error": "alert_id is required"}), 400
    found = rows("SELECT * FROM alerts WHERE id=?", (aid,))
    if not found:
        return jsonify({"error": "Alert not found"}), 404
    result = AI_COPILOT.triage_alert(
        found[0],
        rows,
        backend=p.get("backend", "auto"),
        api_key=p.get("api_key", ""),
        model_name=p.get("model", ""),
    )
    return jsonify(result)


@app.post("/api/ai/ask")
def ai_ask():
    p = request.get_json(silent=True) or {}
    question = (p.get("question") or "").strip()
    if not question:
        return jsonify({"error": "question is required"}), 400
    result = AI_COPILOT.ask(
        question,
        rows,
        backend=p.get("backend", "auto"),
        api_key=p.get("api_key", ""),
        model_name=p.get("model", ""),
    )
    return jsonify(result)


@app.get("/api/reports/export")
def export_report():
    fmt = request.args.get("format", "md").lower()
    al = rows("SELECT * FROM alerts ORDER BY timestamp DESC")
    inc = rows("SELECT * FROM incidents ORDER BY updated_at DESC")
    ev_cnt = rows("SELECT COUNT(*) AS cnt FROM events")[0]["cnt"]
    mitre_rows = rows(
        "SELECT technique_id, technique_name, COUNT(*) cnt FROM alerts GROUP BY technique_id, technique_name ORDER BY cnt DESC"
    )
    intel_rows = rows("SELECT * FROM intel ORDER BY risk_score DESC LIMIT 10")
    soar_rows = rows("SELECT * FROM soar_audit ORDER BY timestamp DESC LIMIT 10")

    if fmt == "json":
        return jsonify(
            {
                "generated_at": now(),
                "total_events": ev_cnt,
                "alerts": al,
                "incidents": inc,
                "mitre": mitre_rows,
                "intel": intel_rows,
                "soar_audit": soar_rows,
            }
        )

    lines = [
        "# Nightwatch SOC — Threat & Incident Response Report",
        f"Generated: `{now()}`",
        "",
        "## Executive Summary",
        f"- **Total Normalized Events:** {ev_cnt}",
        f"- **Total Security Alerts:** {len(al)}",
        f"- **Active Incidents:** {sum(1 for x in inc if x['status'] not in ('Resolved','Closed'))}",
        f"- **SOAR Audited Actions:** {len(soar_rows)}",
        "",
        "## Priority Alerts",
    ]
    for a in al[:20]:
        lines.append(
            f"- **[{a['severity']}] {a['detection_name']}** (`{a['id']}` | `{a['technique_id']}`) — "
            f"Src `{a['source_ip']}` -> Host `{a['destination']}` | ML Score: `{a.get('ml_score', 0)}/100` | Status: `{a['status']}`"
        )
    lines.extend(["", "## MITRE ATT&CK Coverage"])
    for m in mitre_rows:
        lines.append(f"- `{m['technique_id']}` **{m['technique_name']}**: {m['cnt']} detection(s)")
    lines.extend(["", "## SOAR Audit Trail (SHA-256 Chain)"])
    for s in soar_rows:
        lines.append(f"- `{s['id']}` **{s['playbook_name']}** -> target `{s['target']}` (`sha256:{s['entry_hash'][:16]}...`)")

    md_text = "\n".join(lines) + "\n"
    return Response(
        md_text,
        mimetype="text/markdown",
        headers={"Content-Disposition": "attachment; filename=nightwatch-soc-report.md"},
    )


@app.post("/api/simulate")
def simulate():
    kind = (request.get_json(silent=True) or {}).get("type", "brute_force")
    created = []
    templates = {
        "brute_force": {
            "source_ip": "203.0.113.44",
            "username": "admin",
            "hostname": "AUTH-01",
            "event_type": "authentication",
            "action": "failed",
            "severity": "HIGH",
            "port": 22,
            "message": "Failed password for invalid user admin from 203.0.113.44 port 22 ssh2",
        },
        "web_attack": {
            "source_ip": "185.220.101.4",
            "hostname": "WEB-01",
            "event_type": "web_request",
            "action": "blocked",
            "severity": "HIGH",
            "port": 443,
            "message": "GET /search?q=1 UNION SELECT password FROM users",
        },
        "powershell": {
            "source_ip": "10.24.5.77",
            "username": "a.chen",
            "hostname": "ENG-LT-07",
            "event_type": "process_execution",
            "action": "started",
            "severity": "HIGH",
            "message": "powershell.exe -enc SQBFAFgAKABOAGUAdwAtAE8AYgBqAGUAYwB0ACAATgBlAHQALgBXAGUAYgBDAGwAaQBlAG4AdAApACkA download cradle",
        },
        "zero_day_ml": {
            "source_ip": "198.51.100.88",
            "username": "svc-api",
            "hostname": "API-GW-01",
            "event_type": "web_request",
            "action": "blocked",
            "severity": "MEDIUM",
            "port": 8443,
            "timestamp": "2026-12-09T03:14:00+00:00",
            "message": "POST /v1/token/exchange payload=8f9A2kL0pQzX7mW3vR5tY9cB1nM4jH6sD8gF0lK3qP7zX9cV2bN5mQ8wE1rT4yU6iO9pA2sD5fG8hJ1kL4zX7cV0bN3mQ6==",
        },
        "insider_exfil": {
            "source_ip": "10.24.9.50",
            "username": "e.vance",
            "hostname": "CORP-FIN-03",
            "event_type": "web_request",
            "action": "allowed",
            "severity": "HIGH",
            "port": 443,
            "message": "GET /hr/payroll/db/export_2026.csv HTTP 200",
        },
        "cred_dump": {
            "source_ip": "10.24.5.77",
            "username": "a.chen",
            "hostname": "ENG-LT-07",
            "event_type": "process_execution",
            "action": "started",
            "severity": "CRITICAL",
            "message": "rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump lsass.exe dump.bin full",
        },
    }
    count = 6 if kind == "brute_force" else 1
    chosen = templates.get(kind, templates["brute_force"])
    for _ in range(count):
        created.append(insert_event(chosen)[1])
    return jsonify(
        {
            "generated": sum(map(len, created)),
            "message": f"Generated telemetry drill ({kind}) and scored with Rules + Sigma + UEBA + IsolationForest ML.",
        }
    )


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=int(os.getenv("PORT", 5000)), debug=False, threaded=True)
