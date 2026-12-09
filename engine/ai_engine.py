import ipaddress
import math
import os
import re
from collections import Counter

import numpy as np
import requests
from sklearn.ensemble import IsolationForest
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity
from sklearn.preprocessing import StandardScaler

SENSITIVE_PORTS = {21, 22, 23, 25, 445, 1433, 3306, 3389, 4444, 5555, 5900, 6667, 8080, 8443}
SUSPICIOUS_TOKENS = re.compile(
    r"(?:-enc\b|encodedcommand|union\s+select|or\s+1\s*=\s*1|drop\s+table|"
    r"downloadstring|invoke-expression|\biex\b|frombase64|/etc/passwd|/etc/shadow|"
    r"mimikatz|certutil|bitsadmin|/hr/payroll|/admin/keys|net\s+localgroup|chmod\s+\+s)",
    re.IGNORECASE,
)

MITRE_KNOWLEDGE_BASE = [
    {
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "tactic": "Credential Access",
        "summary": "Repeated authentication failures targeting SSH, RDP, or web portals to guess credentials.",
        "false_positives": "Misconfigured automated service accounts, forgotten cron SSH keys, or password rotation bugs.",
        "containment_steps": [
            "Block offending external source IP at perimeter firewall or fail2ban jail.",
            "Enforce key-based SSH auth and disable password authentication on internet-facing hosts.",
            "Verify whether any subsequent logins from the same source succeeded (T1078 escalation check).",
        ],
        "linux_cmd": "sudo ufw deny from {source_ip} to any comment 'Nightwatch-SOC Brute Force T1110'",
        "windows_cmd": "New-NetFirewallRule -DisplayName 'Nightwatch-Block-{source_ip}' -Direction Inbound -RemoteAddress {source_ip} -Action Block",
    },
    {
        "technique_id": "T1078",
        "technique_name": "Valid Accounts",
        "tactic": "Defense Evasion / Initial Access",
        "summary": "Successful login observed immediately after brute-force bursts, off-hours access, or anomalous source.",
        "false_positives": "User mistyped password several times before entering correct credentials or switched VPN exit.",
        "containment_steps": [
            "Revoke active OAuth/SSH/Kerberos sessions for compromised user account.",
            "Trigger mandatory credential & MFA reset with user out-of-band verification.",
            "Audit process execution and privilege changes spawned right after login timestamp.",
        ],
        "linux_cmd": "sudo passwd -l {username} && sudo pkill -u {username}",
        "windows_cmd": "Disable-LocalUser -Name '{username}'; Stop-Process -IncludeUserName -Force",
    },
    {
        "technique_id": "T1059.001",
        "technique_name": "PowerShell",
        "tactic": "Execution",
        "summary": "Obfuscated, Base64-encoded (-enc), or remote download-cradle PowerShell command execution.",
        "false_positives": "Signed endpoint management scripts (SCCM/Intune) using Base64 wrapper arguments.",
        "containment_steps": [
            "Capture decoded Base64 scriptblock and full parent process ancestry (PPID).",
            "Isolate affected host network interface if staging or C2 beacon occurred.",
            "Enable PowerShell ScriptBlock Logging (Event ID 4104) & Constrained Language Mode.",
        ],
        "linux_cmd": "pgrep -af 'pwsh|powershell' && ps -ef --forest",
        "windows_cmd": "Get-CimInstance Win32_Process -Filter \"Name='powershell.exe'\" | Select ProcessId,ParentProcessId,CommandLine",
    },
    {
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "summary": "SQL injection (UNION SELECT / OR 1=1), command injection, or path traversal probing against web services.",
        "false_positives": "Authorized vulnerability scanners (Nuclei/OWASP ZAP) or automated penetration tests.",
        "containment_steps": [
            "Block attacker IP / ASN on WAF or reverse proxy rate-limiter.",
            "Inspect web application database error logs to confirm payload execution vs 403 block.",
            "Verify parameterized SQL prepared statements on targeted URI endpoint.",
        ],
        "linux_cmd": "sudo iptables -I INPUT -s {source_ip} -p tcp --dport 443 -j DROP",
        "windows_cmd": "New-NetFirewallRule -DisplayName 'Nightwatch-WAF-Block-{source_ip}' -Direction Inbound -RemoteAddress {source_ip} -Action Block",
    },
    {
        "technique_id": "T1046",
        "technique_name": "Network Service Scanning",
        "tactic": "Discovery",
        "summary": "Rapid connection fan-out across 8+ distinct destination TCP/UDP ports for service enumeration.",
        "false_positives": "Prometheus/Nagios network health probers or authorized Nessus discovery scans.",
        "containment_steps": [
            "Quarantine source host or rate-limit SYN packets from scanner IP.",
            "Audit exposed ports on target hosts and restrict internal lateral movement subnets.",
            "Correlate follow-on exploit traffic targeting discovered open ports.",
        ],
        "linux_cmd": "sudo ufw deny from {source_ip} to any && sudo ss -tunap",
        "windows_cmd": "Get-NetTCPConnection -RemoteAddress {source_ip} | Format-Table LocalPort,State,OwningProcess",
    },
    {
        "technique_id": "T1068",
        "technique_name": "Exploitation for Privilege Escalation",
        "tactic": "Privilege Escalation",
        "summary": "Unauthorized administrative group additions, sudo escalation, or local admin token abuse.",
        "false_positives": "Approved IAM change ticket or IT helpdesk onboarding automation.",
        "containment_steps": [
            "Remove unauthorized user or service principal from Administrators / sudoers immediately.",
            "Rotate local administrator and krbtgt/service secrets on affected server.",
            "Acquire volatile memory / process snapshot for rootkit or persistence checks.",
        ],
        "linux_cmd": "sudo deluser {username} sudo && sudo grep -E 'sudo|root' /var/log/auth.log | tail -n 30",
        "windows_cmd": "net localgroup Administrators {username} /delete; wevtutil qe Security /q:\"*[System[(EventID=4732)]]\" /c:10 /f:text",
    },
    {
        "technique_id": "T1071",
        "technique_name": "Application Layer Protocol (C2)",
        "tactic": "Command and Control",
        "summary": "Outbound host connections toward known malicious Tor exits, ThreatFox indicators, or C2 infrastructure.",
        "false_positives": "Security researcher browser traffic or proxy node reassignments.",
        "containment_steps": [
            "Block outbound traffic to indicator IP/domain at egress proxy and firewall.",
            "Identify exact process PID owning outbound socket connection.",
            "Inspect DNS query cache and proxy logs for beaconing regularity.",
        ],
        "linux_cmd": "sudo ss -tunp dst {source_ip} && sudo iptables -I OUTPUT -d {source_ip} -j DROP",
        "windows_cmd": "New-NetFirewallRule -DisplayName 'Nightwatch-Egress-{source_ip}' -Direction Outbound -RemoteAddress {source_ip} -Action Block",
    },
    {
        "technique_id": "T1048",
        "technique_name": "Exfiltration Over Alternative Protocol / Insider",
        "tactic": "Exfiltration",
        "summary": "Anomalous sensitive archive/payroll/blueprint/credential access or high-entropy outbound transfers.",
        "false_positives": "Scheduled encrypted backup jobs or authorized HR payroll close batch.",
        "containment_steps": [
            "Temporarily suspend suspicious token or internal employee access pending manager review.",
            "Audit proxy bytes-out volume and DLP file access audit trails.",
            "Preserve raw HTTP access & firewall flow logs for forensic timeline.",
        ],
        "linux_cmd": "sudo lsof +D /var/www /srv 2>/dev/null | head -n 30",
        "windows_cmd": "Get-SmbOpenFile | Select ClientUserName,Path | Format-Table -AutoSize",
    },
    {
        "technique_id": "T1003",
        "technique_name": "OS Credential Dumping",
        "tactic": "Credential Access",
        "summary": "Attempts to extract hashes/secrets from LSASS memory, SAM registry hive, or /etc/shadow.",
        "false_positives": "Endpoint EDR memory integrity backup drivers.",
        "containment_steps": [
            "Network-isolate host immediately to stop lateral pass-the-hash movement.",
            "Invalidate all active credentials cached on the host.",
            "Inspect Event ID 10 Sysmon LSASS access and dump initiating binary hash.",
        ],
        "linux_cmd": "sudo ausearch -f /etc/shadow -ts recent",
        "windows_cmd": "Get-Process lsass; reg query HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa /v RunAsPPL",
    },
]


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return round(-sum((c / n) * math.log2(c / n) for c in counts.values()), 3)


def is_public_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(str(ip_str).strip())
        # Treat RFC 5737 TEST-NET simulation ranges as external rather than internal RFC1918
        for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"):
            if ip_obj in ipaddress.ip_network(net):
                return True
        return not (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        )
    except ValueError:
        return False


def _extract_hour(ts_str: str) -> int:
    m = re.search(r"T(\d{2}):", str(ts_str or ""))
    if m:
        return int(m.group(1))
    m2 = re.search(r"\b(\d{2}):\d{2}:\d{2}\b", str(ts_str or ""))
    if m2:
        return int(m2.group(1))
    return 12


def _synthetic_baseline():
    """Generate clean baseline benign telemetry vectors so IsolationForest is immediately calibrated even on an empty DB."""
    normals = []
    rng = np.random.default_rng(42)
    sample_msgs = [
        "GET /index.html HTTP 200",
        "GET /api/health HTTP 200",
        "GET /static/app.js HTTP 200",
        "User logged in cleanly via SSO session",
        "Scheduled service heartbeat check OK",
        "TLS handshake completed with internal gateway",
        "GET /dashboard/metrics HTTP 200",
        "DNS lookup internal.corp A record resolved",
    ]
    for _ in range(120):
        msg = sample_msgs[int(rng.integers(0, len(sample_msgs)))]
        normals.append(
            {
                "source_ip": f"10.24.1.{int(rng.integers(10, 90))}",
                "event_type": "web_request" if rng.random() < 0.6 else "authentication",
                "action": "allowed" if rng.random() < 0.85 else "success",
                "port": int(rng.choice([80, 443, 8080])) if rng.random() < 0.7 else None,
                "timestamp": f"2026-12-09T{int(rng.integers(8, 19)):02d}:15:00+00:00",
                "message": msg,
            }
        )
    return normals


class BehavioralAnomalyModel:
    """Unsupervised ML telemetry anomaly detector using scikit-learn IsolationForest + feature attribution."""

    FEATURE_NAMES = [
        "msg_length",
        "shannon_entropy",
        "symbol_ratio",
        "external_ip",
        "port_risk",
        "failure_flag",
        "off_hours",
        "event_risk",
        "burst_velocity",
        "digit_ratio",
    ]

    EVENT_RISK_MAP = {
        "privilege_change": 1.0,
        "process_execution": 0.85,
        "authentication": 0.55,
        "network_connection": 0.55,
        "web_request": 0.45,
        "web_traffic": 0.45,
        "security_event": 0.3,
    }

    def __init__(self):
        self.scaler = StandardScaler()
        self.model = IsolationForest(
            n_estimators=100,
            contamination=0.08,
            random_state=42,
        )
        self.mean_vec = None
        self.std_vec = None
        self.trained_samples = 0
        self.fit([])

    @classmethod
    def featurize(cls, event: dict, recent_src_count: int = 1) -> tuple[np.ndarray, dict]:
        msg = str(event.get("message") or "")
        msg_len = len(msg)
        ent = shannon_entropy(msg)
        suspicious_chars = sum(1 for ch in msg if ch in "';=-|&$<>()%/{}[]")
        sym_ratio = suspicious_chars / max(msg_len, 1)
        digit_ratio = sum(1 for ch in msg if ch.isdigit()) / max(msg_len, 1)

        src_ip = event.get("source_ip") or event.get("src_ip") or ""
        ext_ip = 1.0 if is_public_ip(src_ip) else 0.0

        port_val = event.get("port")
        try:
            port_int = int(port_val) if port_val is not None else 0
        except (TypeError, ValueError):
            port_int = 0
        if port_int in SENSITIVE_PORTS:
            port_risk = 1.0
        elif port_int in (80, 443, 53):
            port_risk = 0.25
        elif port_int > 1024:
            port_risk = 0.65
        else:
            port_risk = 0.1

        action = str(event.get("action") or "").lower()
        failure_flag = 1.0 if action in ("failed", "failure", "blocked", "denied") else 0.0

        hour = _extract_hour(event.get("timestamp", ""))
        off_hours = 1.0 if (hour < 6 or hour >= 22) else 0.0

        ev_type = str(event.get("event_type") or "security_event")
        ev_risk = cls.EVENT_RISK_MAP.get(ev_type, 0.3)

        velocity = min(float(max(1, recent_src_count)), 25.0)
        vec = np.array(
            [
                float(min(msg_len, 600)),
                ent,
                sym_ratio,
                ext_ip,
                port_risk,
                failure_flag,
                off_hours,
                ev_risk,
                velocity,
                digit_ratio,
            ],
            dtype=float,
        )
        meta = {
            "entropy": ent,
            "symbol_ratio": round(sym_ratio, 3),
            "external_ip": bool(ext_ip),
            "port": port_int or None,
            "off_hours": bool(off_hours),
            "velocity": int(velocity),
            "suspicious_token_hit": bool(SUSPICIOUS_TOKENS.search(msg)),
        }
        return vec, meta

    def fit(self, db_events: list[dict]):
        corpus = _synthetic_baseline()
        # Include observed benign/low-severity DB events so model adapts to environment
        for ev in db_events or []:
            if str(ev.get("severity", "")).upper() in ("LOW", "MEDIUM") and not SUSPICIOUS_TOKENS.search(str(ev.get("message", ""))):
                corpus.append(ev)

        matrix = np.vstack([self.featurize(e, 1)[0] for e in corpus])
        scaled = self.scaler.fit_transform(matrix)
        self.model.fit(scaled)
        self.mean_vec = matrix.mean(axis=0)
        self.std_vec = np.maximum(matrix.std(axis=0), 1e-4)
        self.trained_samples = len(corpus)

    def score_event(self, event: dict, recent_src_count: int = 1) -> dict:
        vec, meta = self.featurize(event, recent_src_count=recent_src_count)
        scaled = self.scaler.transform(vec.reshape(1, -1))
        # decision_function: >0 normal, <0 anomalous (typical range -0.25 to +0.20)
        raw_df = float(self.model.decision_function(scaled)[0])
        # Map cleanly to 0..100 anomaly risk score
        ml_prob = 1.0 / (1.0 + math.exp(raw_df * 14.0))
        base_score = ml_prob * 75.0

        reasons = []
        if meta["entropy"] >= 4.8:
            base_score += 22.0
            reasons.append(f"High obfuscated/encoded Shannon entropy ({meta['entropy']} bits)")
        elif meta["entropy"] >= 4.2:
            base_score += 12.0
            reasons.append(f"Elevated payload Shannon entropy ({meta['entropy']} bits)")
        if meta["suspicious_token_hit"]:
            base_score += 22.0
            reasons.append("Suspicious exploit/execution token density")
        if meta["symbol_ratio"] >= 0.12:
            base_score += 8.0
            reasons.append(f"Elevated special-symbol ratio ({meta['symbol_ratio']:.2f})")
        if meta["velocity"] >= 4:
            base_score += min(18.0, meta["velocity"] * 2.5)
            reasons.append(f"Source burst velocity ({meta['velocity']} events in short window)")
        if meta["external_ip"] and meta["port"] in SENSITIVE_PORTS:
            base_score += 12.0
            reasons.append(f"External source targeting sensitive port {meta['port']}")
        if meta["off_hours"]:
            base_score += 7.0
            reasons.append("Off-hours activity window (22:00-06:00 UTC)")

        # Feature z-score attribution fallback when no heuristic triggered
        z_scores = (vec - self.mean_vec) / self.std_vec
        if not reasons:
            top_idx = int(np.argmax(np.abs(z_scores)))
            if abs(z_scores[top_idx]) >= 1.8:
                reasons.append(
                    f"Statistical deviation on {self.FEATURE_NAMES[top_idx]} ({z_scores[top_idx]:+.1f}σ)"
                )
            else:
                reasons.append("Within normal behavioral baseline")

        score = int(round(max(1.0, min(99.0, base_score))))
        return {
            "score": score,
            "is_anomaly": score >= 70,
            "decision_margin": round(raw_df, 4),
            "reasons": reasons,
            "telemetry_meta": meta,
            "model": f"IsolationForest(n=100, baseline={self.trained_samples})",
        }


class MitreRagEngine:
    """Real TF-IDF + cosine-similarity retriever over MITRE ATT&CK and NIST SP 800-61 containment playbooks."""

    def __init__(self):
        self.kb = MITRE_KNOWLEDGE_BASE
        docs = [
            f"{item['technique_id']} {item['technique_name']} {item['tactic']} {item['summary']} {' '.join(item['containment_steps'])}"
            for item in self.kb
        ]
        self.vectorizer = TfidfVectorizer(stop_words="english", ngram_range=(1, 2))
        self.doc_matrix = self.vectorizer.fit_transform(docs)

    def retrieve(self, query: str, top_k: int = 3) -> list[dict]:
        clean = (query or "").strip()
        if not clean:
            return []
        q_vec = self.vectorizer.transform([clean])
        sims = cosine_similarity(q_vec, self.doc_matrix)[0]
        ranked_idx = np.argsort(sims)[::-1][:top_k]
        results = []
        for idx in ranked_idx:
            score = float(sims[idx])
            item = dict(self.kb[int(idx)])
            item["similarity"] = round(score, 3)
            results.append(item)
        return results


class SocAiCopilot:
    """
    Zero-cost-capable AI SOC Analyst Engine.
    Backends supported:
      1. Built-in Local ML + TF-IDF MITRE RAG Engine (always available, $0, offline-safe)
      2. Optional Local Ollama HTTP server (127.0.0.1:11434, $0 open-source LLMs)
      3. Optional BYO Free Cloud Tier (Groq or Google Gemini runtime/env key, never saved to repo)
    """

    def __init__(self, ml_model: BehavioralAnomalyModel, rag_engine: MitreRagEngine):
        self.ml = ml_model
        self.rag = rag_engine
        self.ollama_url = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434")

    def detect_backends(self) -> dict:
        ollama_models = []
        try:
            r = requests.get(f"{self.ollama_url}/api/tags", timeout=0.6)
            if r.status_code == 200:
                ollama_models = [m.get("name") for m in r.json().get("models", []) if m.get("name")]
        except Exception:
            ollama_models = []

        return {
            "default_backend": "ollama" if ollama_models else "local-ml-rag",
            "local_ml_rag": {
                "ready": True,
                "model": self.ml.score_event({"message": "health"}, 1)["model"],
                "rag_playbooks": len(self.rag.kb),
                "cost": "$0 (100% offline/local)",
            },
            "ollama": {
                "available": bool(ollama_models),
                "models": ollama_models,
                "url": self.ollama_url,
            },
            "byo_free_cloud": {
                "groq_configured": bool(os.getenv("GROQ_API_KEY")),
                "gemini_configured": bool(os.getenv("GEMINI_API_KEY")),
            },
        }

    def triage_alert(
        self,
        alert: dict,
        rows_fn,
        backend: str = "auto",
        api_key: str = "",
        model_name: str = "",
    ) -> dict:
        src_ip = alert.get("source_ip") or "unknown"
        host = alert.get("destination") or "unknown"
        user = alert.get("username") or "unknown"
        tid = alert.get("technique_id") or ""

        related_events = rows_fn(
            "SELECT id, timestamp, event_type, action, source_ip, username, hostname, message, port, severity, ml_score "
            "FROM events WHERE source_ip=? OR hostname=? OR (username=? AND username!='unknown') "
            "ORDER BY timestamp DESC LIMIT 12",
            (src_ip, host, user),
        )
        intel_hits = rows_fn(
            "SELECT * FROM intel WHERE indicator=? LIMIT 3",
            (src_ip,),
        )
        linked_event = (
            rows_fn("SELECT * FROM events WHERE id=? LIMIT 1", (alert.get("event_id"),)) or [{}]
        )[0]
        if not linked_event:
            linked_event = {
                "source_ip": src_ip,
                "hostname": host,
                "username": user,
                "message": alert.get("evidence") or alert.get("description") or "",
                "severity": alert.get("severity") or "MEDIUM",
                "timestamp": alert.get("timestamp"),
                "event_type": "security_event",
            }

        ml_eval = self.ml.score_event(linked_event, recent_src_count=max(1, len(related_events)))
        rag_query = f"{tid} {alert.get('detection_name','')} {alert.get('description','')} {alert.get('evidence','')}"
        playbooks = self.rag.retrieve(rag_query, top_k=2)
        top_pb = playbooks[0] if playbooks else None

        # Format concrete OS/Firewall commands with sanitized values
        safe_ip = re.sub(r"[^0-9A-Fa-f:\.]", "", src_ip) or "0.0.0.0"
        safe_user = re.sub(r"[^A-Za-z0-9_.-]", "", user) or "compromised-user"
        commands = []
        if top_pb:
            commands = [
                {
                    "os": "Linux / UFW / Iptables",
                    "cmd": top_pb["linux_cmd"].format(source_ip=safe_ip, username=safe_user),
                },
                {
                    "os": "Windows / PowerShell",
                    "cmd": top_pb["windows_cmd"].format(source_ip=safe_ip, username=safe_user),
                },
            ]

        kill_chain = [
            {
                "timestamp": ev.get("timestamp"),
                "event_type": ev.get("event_type"),
                "action": ev.get("action"),
                "message": ev.get("message"),
                "ml_score": ev.get("ml_score"),
            }
            for ev in reversed(related_events[:6])
        ]

        fp_likelihood = "Low"
        if alert.get("severity") == "CRITICAL" or intel_hits or ml_eval["is_anomaly"]:
            fp_likelihood = "Very Low (<10%)"
        elif len(related_events) <= 1 and ml_eval["score"] < 45:
            fp_likelihood = "Moderate (~40%) — verify whether authorized scanner/admin action"

        deterministic_summary = (
            f"Detection **{alert.get('detection_name')}** (`{tid or 'Behavioral'}`) on host `{host}` "
            f"involving source `{src_ip}` and user `{user}`. "
            f"Correlated {len(related_events)} historical event(s); IsolationForest ML score is "
            f"**{ml_eval['score']}/100** ({'; '.join(ml_eval['reasons'])})."
        )
        if intel_hits:
            deterministic_summary += (
                f" Threat Intel flags `{src_ip}` as **{intel_hits[0]['reputation']}** "
                f"(Risk {intel_hits[0]['risk_score']}/100: {intel_hits[0]['context']})."
            )

        ai_narrative = deterministic_summary
        used_backend = "local-ml-rag"

        # Optional free LLM synthesis grounded strictly in verified telemetry above
        prompt = (
            "You are a Tier-3 SOC Analyst. Summarize this alert concisely in 3 bullet sections "
            "(Root Cause, Blast Radius, Immediate Action) using ONLY the facts below:\n"
            f"Alert: {alert.get('detection_name')} ({alert.get('severity')}) | MITRE {tid}\n"
            f"Host: {host} | Source IP: {src_ip} | User: {user}\n"
            f"Evidence: {alert.get('evidence')} | ML Score: {ml_eval['score']}/100 ({ml_eval['reasons']})\n"
            f"Related Events Count: {len(related_events)} | Threat Intel: {intel_hits}\n"
        )
        llm_reply, llm_provider = self._try_llm(prompt, backend=backend, api_key=api_key, model_name=model_name)
        if llm_reply:
            ai_narrative = llm_reply
            used_backend = llm_provider

        return {
            "alert_id": alert.get("id"),
            "backend_used": used_backend,
            "summary": ai_narrative,
            "confidence": min(99, max(ml_eval["score"], 82 if alert.get("severity") in ("CRITICAL", "HIGH") else 64)),
            "false_positive_risk": fp_likelihood,
            "ml_analysis": ml_eval,
            "intel_matches": intel_hits,
            "kill_chain": kill_chain,
            "mitre_playbooks": playbooks,
            "containment_steps": top_pb["containment_steps"] if top_pb else [],
            "remediation_commands": commands,
        }

    def ask(
        self,
        question: str,
        rows_fn,
        backend: str = "auto",
        api_key: str = "",
        model_name: str = "",
    ) -> dict:
        q = (question or "").strip()
        if not q:
            return {"error": "Empty query"}

        low = q.lower()
        ip_match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", q)
        mitre_match = re.search(r"\b(T\d{4}(?:\.\d{3})?)\b", q, re.IGNORECASE)

        sql_alerts = []
        sql_events = []

        if ip_match:
            ip = ip_match.group(0)
            sql_alerts = rows_fn("SELECT * FROM alerts WHERE source_ip=? ORDER BY timestamp DESC LIMIT 10", (ip,))
            sql_events = rows_fn("SELECT * FROM events WHERE source_ip=? ORDER BY timestamp DESC LIMIT 12", (ip,))
        elif mitre_match:
            tid = mitre_match.group(1).upper()
            sql_alerts = rows_fn("SELECT * FROM alerts WHERE UPPER(technique_id) LIKE ? ORDER BY timestamp DESC LIMIT 10", (f"{tid}%",))
            sql_events = rows_fn("SELECT * FROM events ORDER BY timestamp DESC LIMIT 8")
        elif "critical" in low:
            sql_alerts = rows_fn("SELECT * FROM alerts WHERE severity='CRITICAL' ORDER BY timestamp DESC LIMIT 10")
            sql_events = rows_fn("SELECT * FROM events WHERE severity='CRITICAL' ORDER BY timestamp DESC LIMIT 10")
        elif "ml" in low or "anomal" in low or "entropy" in low or "zero" in low:
            sql_events = rows_fn("SELECT * FROM events ORDER BY COALESCE(ml_score, 0) DESC, timestamp DESC LIMIT 10")
            sql_alerts = rows_fn("SELECT * FROM alerts ORDER BY timestamp DESC LIMIT 8")
        else:
            # Token match against message, username, hostname, detection_name
            tokens = [t for t in re.findall(r"[a-zA-Z0-9._-]{3,}", q) if t.lower() not in {"show", "find", "what", "which", "about", "with", "from", "the", "are", "how", "why", "explain", "all", "alerts", "events"}]
            if tokens:
                tok = f"%{tokens[0]}%"
                sql_alerts = rows_fn(
                    "SELECT * FROM alerts WHERE detection_name LIKE ? OR description LIKE ? OR destination LIKE ? OR username LIKE ? OR source_ip LIKE ? ORDER BY timestamp DESC LIMIT 10",
                    (tok, tok, tok, tok, tok),
                )
                sql_events = rows_fn(
                    "SELECT * FROM events WHERE message LIKE ? OR hostname LIKE ? OR username LIKE ? OR source_ip LIKE ? ORDER BY timestamp DESC LIMIT 10",
                    (tok, tok, tok, tok),
                )
            if not sql_alerts and not sql_events:
                sql_alerts = rows_fn("SELECT * FROM alerts ORDER BY timestamp DESC LIMIT 8")
                sql_events = rows_fn("SELECT * FROM events ORDER BY timestamp DESC LIMIT 8")

        intel_rows = rows_fn("SELECT * FROM intel ORDER BY risk_score DESC LIMIT 5")
        matched_terms = " ".join(
            f"{a.get('technique_id','')} {a.get('detection_name','')} {a.get('description','')}"
            for a in sql_alerts[:4]
        )
        playbooks = self.rag.retrieve(f"{q} {matched_terms}".strip(), top_k=2)

        top_ips = rows_fn(
            "SELECT source_ip, COUNT(*) AS cnt FROM alerts GROUP BY source_ip ORDER BY cnt DESC LIMIT 3"
        )
        ip_summary = ", ".join(f"{r['source_ip']} ({r['cnt']})" for r in top_ips) or "none yet"

        answer = (
            f"Searched live SQLite telemetry for **\"{q}\"**: found **{len(sql_alerts)} alert(s)** "
            f"and **{len(sql_events)} matching event(s)**. "
            f"Top alert-generating sources: {ip_summary}."
        )
        if playbooks:
            answer += (
                f"\n\nClosest MITRE ATT&CK guidance via TF-IDF RAG: **{playbooks[0]['technique_id']} "
                f"({playbooks[0]['technique_name']})** [similarity {playbooks[0]['similarity']}]. "
                f"Recommended action: {playbooks[0]['containment_steps'][0]}"
            )

        used_backend = "local-ml-rag"
        prompt = (
            f"Answer the SOC analyst's question concisely using ONLY this verified SQLite database context:\n"
            f"Question: {q}\n"
            f"Matching Alerts ({len(sql_alerts)}): {[ {k:a[k] for k in ('id','detection_name','severity','source_ip','destination','username','technique_id') if k in a} for a in sql_alerts[:6] ]}\n"
            f"Matching Events ({len(sql_events)}): {[ {k:e[k] for k in ('event_type','action','source_ip','hostname','message','ml_score') if k in e} for e in sql_events[:6] ]}\n"
            f"Threat Intel: {intel_rows[:3]}\n"
        )
        llm_reply, llm_provider = self._try_llm(prompt, backend=backend, api_key=api_key, model_name=model_name)
        if llm_reply:
            answer = llm_reply
            used_backend = llm_provider

        return {
            "question": q,
            "backend_used": used_backend,
            "answer": answer,
            "matched_alerts": sql_alerts[:6],
            "matched_events": sql_events[:6],
            "rag_playbooks": playbooks,
        }

    def _try_llm(self, prompt: str, backend: str = "auto", api_key: str = "", model_name: str = "") -> tuple[str | None, str]:
        if backend == "local-ml-rag":
            return None, "local-ml-rag"

        # 1. Free Local Ollama
        if backend in ("auto", "ollama"):
            try:
                tags_resp = requests.get(f"{self.ollama_url}/api/tags", timeout=0.6)
                if tags_resp.status_code == 200:
                    models = [m.get("name") for m in tags_resp.json().get("models", []) if m.get("name")]
                    if models:
                        chosen = model_name or models[0]
                        gen = requests.post(
                            f"{self.ollama_url}/api/generate",
                            json={"model": chosen, "prompt": prompt, "stream": False},
                            timeout=18,
                        )
                        if gen.status_code == 200 and gen.json().get("response"):
                            return gen.json()["response"].strip(), f"ollama:{chosen}"
            except Exception:
                pass

        # 2. Optional Free-Tier Cloud BYO Groq
        groq_key = api_key if backend == "groq" else os.getenv("GROQ_API_KEY", "")
        if groq_key and backend in ("auto", "groq"):
            try:
                chosen = model_name or "llama-3.1-8b-instant"
                r = requests.post(
                    "https://api.groq.com/openai/v1/chat/completions",
                    headers={"Authorization": f"Bearer {groq_key}", "Content-Type": "application/json"},
                    json={"model": chosen, "messages": [{"role": "user", "content": prompt}], "temperature": 0.2, "max_tokens": 420},
                    timeout=12,
                )
                if r.status_code == 200:
                    text = r.json()["choices"][0]["message"]["content"].strip()
                    return text, f"groq:{chosen}"
            except Exception:
                pass

        # 3. Optional Free-Tier Cloud BYO Google Gemini AI Studio
        gemini_key = api_key if backend == "gemini" else os.getenv("GEMINI_API_KEY", "")
        if gemini_key and backend in ("auto", "gemini"):
            try:
                chosen = model_name or "gemini-2.0-flash"
                r = requests.post(
                    f"https://generativelanguage.googleapis.com/v1beta/models/{chosen}:generateContent?key={gemini_key}",
                    headers={"Content-Type": "application/json"},
                    json={"contents": [{"parts": [{"text": prompt}]}]},
                    timeout=12,
                )
                if r.status_code == 200:
                    candidates = r.json().get("candidates") or []
                    if candidates:
                        parts = candidates[0].get("content", {}).get("parts", [])
                        if parts and parts[0].get("text"):
                            return parts[0]["text"].strip(), f"gemini:{chosen}"
            except Exception:
                pass

        return None, "local-ml-rag"
