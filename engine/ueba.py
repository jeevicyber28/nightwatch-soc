import math
import re
from collections import defaultdict

from engine.ai_engine import is_public_ip


def _extract_hour(ts: str) -> int:
    m = re.search(r"T(\d{2}):", str(ts or ""))
    if m:
        return int(m.group(1))
    m2 = re.search(r"\b(\d{2}):\d{2}:\d{2}\b", str(ts or ""))
    return int(m2.group(1)) if m2 else 12


def compute_ueba_profiles(rows_fn) -> dict:
    """
    Compute stateful peer-group and per-entity behavioral baselines (UEBA)
    for Users and Hosts directly from normalized SQLite events and alerts.
    """
    events = rows_fn("SELECT * FROM events ORDER BY timestamp DESC LIMIT 500")
    alerts = rows_fn("SELECT * FROM alerts WHERE status NOT IN ('Resolved', 'False Positive')")

    user_buckets = defaultdict(list)
    host_buckets = defaultdict(list)

    for ev in events:
        u = ev.get("username") or "unknown"
        h = ev.get("hostname") or "unknown"
        if u != "unknown":
            user_buckets[u].append(ev)
        if h != "unknown":
            host_buckets[h].append(ev)

    alerts_by_user = defaultdict(list)
    alerts_by_host = defaultdict(list)
    for al in alerts:
        u = al.get("username") or "unknown"
        h = al.get("destination") or "unknown"
        if u != "unknown":
            alerts_by_user[u].append(al)
        if h != "unknown":
            alerts_by_host[h].append(al)

    def _summarize_entities(buckets, alert_map, kind: str) -> list[dict]:
        counts = [len(v) for v in buckets.values()] or [1]
        peer_mean = sum(counts) / len(counts)
        variance = sum((c - peer_mean) ** 2 for c in counts) / max(len(counts), 1)
        peer_std = max(math.sqrt(variance), 1.0)

        profiles = []
        for name, evs in buckets.items():
            ext_ips = {e["source_ip"] for e in evs if e.get("source_ip") and is_public_ip(e["source_ip"])}
            all_ips = {e["source_ip"] for e in evs if e.get("source_ip") and e["source_ip"] != "unknown"}
            hours = [_extract_hour(e.get("timestamp", "")) for e in evs]
            off_hours_cnt = sum(1 for h in hours if h < 6 or h >= 22)
            fail_cnt = sum(1 for e in evs if e.get("action") in ("failed", "failure", "blocked"))
            priv_cnt = sum(1 for e in evs if e.get("event_type") == "privilege_change")
            ml_scores = [int(e.get("ml_score") or 0) for e in evs]
            avg_ml = round(sum(ml_scores) / max(len(ml_scores), 1), 1)
            max_ml = max(ml_scores) if ml_scores else 0

            z_vol = round((len(evs) - peer_mean) / peer_std, 2)
            ent_alerts = alert_map.get(name, [])
            crit_cnt = sum(1 for a in ent_alerts if a.get("severity") == "CRITICAL")
            high_cnt = sum(1 for a in ent_alerts if a.get("severity") == "HIGH")

            reasons = []
            risk = int(min(100, round(avg_ml * 0.45)))
            if len(ext_ips) >= 2:
                risk += 16
                reasons.append(f"Multi-IP external access ({len(ext_ips)} distinct public IPs)")
            if off_hours_cnt > 0:
                risk += min(18, off_hours_cnt * 7)
                reasons.append(f"{off_hours_cnt} off-hours event(s) (22:00-06:00 UTC)")
            if fail_cnt >= 2:
                risk += min(20, fail_cnt * 4)
                reasons.append(f"High failure ratio ({fail_cnt}/{len(evs)})")
            if priv_cnt > 0:
                risk += 22
                reasons.append("Privilege escalation telemetry observed")
            if z_vol >= 1.5:
                risk += 12
                reasons.append(f"Peer-group volume spike (+{z_vol}σ)")
            if crit_cnt > 0:
                risk += 25
                reasons.append(f"{crit_cnt} active CRITICAL alert(s)")
            elif high_cnt > 0:
                risk += 14
                reasons.append(f"{high_cnt} active HIGH alert(s)")

            if not reasons:
                reasons.append("Within expected peer-group behavioral baseline")

            risk = min(99, max(5, risk))
            baseline_hrs = sorted(set(hours))[:6]
            profiles.append(
                {
                    "entity": name,
                    "entity_type": kind,
                    "event_count": len(evs),
                    "active_alerts": len(ent_alerts),
                    "distinct_ips": len(all_ips),
                    "external_ips": sorted(ext_ips)[:6],
                    "off_hours_events": off_hours_cnt,
                    "failure_rate": round(fail_cnt / max(len(evs), 1), 2),
                    "avg_ml_score": avg_ml,
                    "max_ml_score": max_ml,
                    "peer_z_score": z_vol,
                    "ueba_risk_score": risk,
                    "status": "Critical Risk" if risk >= 75 else ("Elevated Drift" if risk >= 50 else "Baseline Normal"),
                    "baseline_hours": baseline_hrs,
                    "reasons": reasons,
                }
            )
        profiles.sort(key=lambda p: p["ueba_risk_score"], reverse=True)
        return profiles

    users = _summarize_entities(user_buckets, alerts_by_user, "User")
    hosts = _summarize_entities(host_buckets, alerts_by_host, "Host")

    return {
        "users": users,
        "hosts": hosts,
        "summary": {
            "total_entities": len(users) + len(hosts),
            "high_risk_users": sum(1 for u in users if u["ueba_risk_score"] >= 70),
            "high_risk_hosts": sum(1 for h in hosts if h["ueba_risk_score"] >= 70),
        },
    }


def detect_ueba_drift(event: dict, rows_fn) -> str | None:
    """
    Lightweight per-event check for UEBA entity shift (unseen external IP + off-hours on known user).
    Returns an explanation string if a clear multi-signal entity drift occurred, else None.
    """
    user = event.get("username") or "unknown"
    src_ip = event.get("source_ip") or "unknown"
    if user == "unknown" or src_ip == "unknown" or not is_public_ip(src_ip):
        return None

    hist = rows_fn("SELECT source_ip, timestamp FROM events WHERE username=? ORDER BY timestamp DESC LIMIT 25", (user,))
    if len(hist) < 2:
        return None
    known_ips = {h["source_ip"] for h in hist if h.get("source_ip")}
    hr = _extract_hour(event.get("timestamp", ""))
    if src_ip not in known_ips and (hr < 6 or hr >= 22):
        return f"UEBA entity shift for '{user}': unseen external IP {src_ip} during anomalous hour {hr:02d}:00 UTC"
    return None
