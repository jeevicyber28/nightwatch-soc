from collections import defaultdict


KILL_CHAIN_STAGE_ORDER = {
    "T1046": ("1. Recon", 1),
    "T1190": ("2. Initial Access", 2),
    "T1110": ("3. Credential Access", 3),
    "T1110.003": ("3. Credential Access", 3),
    "T1078": ("3. Credential Access", 3),
    "T1003": ("3. Credential Dumping", 3),
    "T1059.001": ("4. Execution", 4),
    "T1027": ("4. Defense Evasion", 4),
    "T1068": ("5. Priv Escalation", 5),
    "T1071": ("6. C2 Channel", 6),
    "T1048": ("7. Exfiltration", 7),
}


def build_attack_graph(rows_fn) -> dict:
    """
    Construct a multi-entity kill-chain attack graph linking:
      Source IP -> Targeted User / Compromised Host -> MITRE Technique
    Enriched with live threat intel reputation and severity risk weighting.
    """
    alerts = rows_fn("SELECT * FROM alerts ORDER BY timestamp DESC LIMIT 80")
    events = rows_fn("SELECT * FROM events ORDER BY timestamp DESC LIMIT 120")
    intel_rows = rows_fn("SELECT * FROM intel")
    intel_map = {r["indicator"]: r for r in intel_rows}

    nodes = {}
    edge_counts = defaultdict(lambda: {"count": 0, "severity": "LOW", "label": ""})

    def ensure_node(nid: str, label: str, kind: str, risk: int = 20, meta: dict | None = None):
        if nid not in nodes:
            nodes[nid] = {
                "id": nid,
                "label": label,
                "kind": kind,
                "risk": int(risk),
                "meta": meta or {},
            }
        else:
            nodes[nid]["risk"] = max(nodes[nid]["risk"], int(risk))

    sev_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}

    def add_edge(src: str, dst: str, label: str, severity: str = "MEDIUM"):
        if not src or not dst or src == dst:
            return
        key = (src, dst, label)
        edge_counts[key]["count"] += 1
        edge_counts[key]["label"] = label
        if sev_rank.get(severity, 1) > sev_rank.get(edge_counts[key]["severity"], 1):
            edge_counts[key]["severity"] = severity

    # Connect alert kill-chains
    for a in alerts:
        sip = a.get("source_ip") or "unknown"
        user = a.get("username") or "unknown"
        host = a.get("destination") or "unknown"
        tid = a.get("technique_id") or "T1059"
        tname = a.get("technique_name") or a.get("detection_name") or tid
        sev = a.get("severity") or "MEDIUM"
        ml = int(a.get("ml_score") or 60)
        intel = intel_map.get(sip)
        ip_risk = max(ml, intel["risk_score"] if intel else (85 if sev == "CRITICAL" else 68))

        ip_id = f"ip:{sip}"
        host_id = f"host:{host}"
        tech_id = f"tech:{tid}"
        stage_lbl, stage_num = KILL_CHAIN_STAGE_ORDER.get(tid, ("4. Execution", 4))

        if sip != "unknown":
            ensure_node(
                ip_id,
                sip,
                "ip",
                risk=ip_risk,
                meta={"reputation": intel["reputation"] if intel else "External/Observed", "role": "Source IP"},
            )
        if host != "unknown":
            ensure_node(
                host_id,
                host,
                "host",
                risk=90 if sev == "CRITICAL" else max(55, ml),
                meta={"role": "Affected Host"},
            )
        ensure_node(
            tech_id,
            f"{tid}\n{tname[:18]}",
            "technique",
            risk=85 if sev == "CRITICAL" else 65,
            meta={"stage": stage_lbl, "stage_num": stage_num, "full_name": tname},
        )

        if user != "unknown":
            user_id = f"user:{user}"
            ensure_node(user_id, user, "user", risk=80 if sev == "CRITICAL" else 60, meta={"role": "Identity"})
            if sip != "unknown":
                add_edge(ip_id, user_id, "targets identity", sev)
            if host != "unknown":
                add_edge(user_id, host_id, "sessions on", sev)
        elif sip != "unknown" and host != "unknown":
            add_edge(ip_id, host_id, a.get("detection_name", "attacks"), sev)

        if host != "unknown":
            add_edge(host_id, tech_id, a.get("detection_name", "triggers"), sev)
        elif sip != "unknown":
            add_edge(ip_id, tech_id, a.get("detection_name", "triggers"), sev)

    # Supplement with non-alert live telemetry edges if graph is small
    for ev in events[:30]:
        sip = ev.get("source_ip") or "unknown"
        host = ev.get("hostname") or "unknown"
        if sip == "unknown" or host == "unknown":
            continue
        ip_id = f"ip:{sip}"
        host_id = f"host:{host}"
        if ip_id in nodes or host_id in nodes:
            ensure_node(ip_id, sip, "ip", risk=int(ev.get("ml_score") or 25))
            ensure_node(host_id, host, "host", risk=int(ev.get("ml_score") or 25))
            add_edge(ip_id, host_id, ev.get("event_type", "traffic"), ev.get("severity", "LOW"))

    edges = [
        {"source": src, "target": dst, "label": info["label"], "count": info["count"], "severity": info["severity"]}
        for (src, dst, _), info in edge_counts.items()
    ]

    # Top blast radius attacker
    out_degree = defaultdict(int)
    for e in edges:
        if e["source"].startswith("ip:"):
            out_degree[e["source"]] += e["count"]
    top_attacker = max(out_degree.items(), key=lambda x: x[1])[0].replace("ip:", "") if out_degree else "None"

    stages_active = sorted(
        {n["meta"]["stage"] for n in nodes.values() if n["kind"] == "technique" and "stage" in n.get("meta", {})}
    )

    return {
        "nodes": list(nodes.values()),
        "edges": edges,
        "stats": {
            "total_nodes": len(nodes),
            "total_edges": len(edges),
            "top_attacker_ip": top_attacker,
            "active_kill_chain_stages": stages_active,
        },
    }
