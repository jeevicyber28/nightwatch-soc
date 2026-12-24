from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import re
import uuid


PLAYBOOKS = {
    "block_ip_perimeter": {
        "name": "Block Malicious IP on Perimeter Firewall",
        "risk_impact": "Drops inbound & outbound packets for offending IP indicator",
        "commands": [
            "sudo ufw insert 1 deny from {target} to any comment 'Nightwatch-SOAR'",
            "New-NetFirewallRule -DisplayName 'NW-SOAR-Block-{target}' -Direction Inbound -RemoteAddress {target} -Action Block",
        ],
    },
    "isolate_compromised_host": {
        "name": "Quarantine Compromised Endpoint",
        "risk_impact": "Isolates host network interface while preserving forensic console",
        "commands": [
            "sudo nmcli device disconnect eth0 || sudo iptables -P OUTPUT DROP",
            "netsh advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound",
        ],
    },
    "revoke_user_sessions": {
        "name": "Revoke Active Sessions & Lock Account",
        "risk_impact": "Invalidates session tokens and enforces out-of-band password reset",
        "commands": [
            "sudo passwd -l {target} && sudo pkill -u {target}",
            "Disable-LocalUser -Name '{target}'; Get-Process -IncludeUserName | Where-Object {{$_.UserName -like '*{target}*'}} | Stop-Process -Force",
        ],
    },
    "mark_false_positive": {
        "name": "Close Alert as Verified False Positive",
        "risk_impact": "Transitions alert workflow state with audited analyst justification",
        "commands": [],
    },
}


def execute_soar_playbook(playbook_id: str, target: str, db, rows_fn, alert_id: str = "", actor: str = "SOC-Analyst") -> dict:
    """
    Execute an audited SOAR playbook action in Nightwatch SOC:
      - Safely sanitizes and validates target identifier (strict IP check for perimeter blocks)
      - Updates SQLite state (intel blocklist, alert triage state, or quarantine incident)
      - Appends an immutable SHA-256 hash-chained record to `soar_audit`
    """
    if playbook_id not in PLAYBOOKS:
        raise ValueError(f"Unsupported SOAR playbook: {playbook_id}")

    pb = PLAYBOOKS[playbook_id]
    raw_target = str(target or "").strip()
    if playbook_id == "block_ip_perimeter":
        try:
            safe_target = str(ipaddress.ip_address(raw_target))
        except ValueError as exc:
            raise ValueError(f"Invalid IP address target for block_ip_perimeter: {raw_target!r}") from exc
    else:
        safe_target = re.sub(r"[^A-Za-z0-9_.:-]", "", raw_target).lstrip("-") or "unknown"

    ts = datetime.now(timezone.utc).isoformat()
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    action_id = "SOAR-" + uuid.uuid4().hex[:8].upper()
    changes = []

    if playbook_id == "block_ip_perimeter" and safe_target != "unknown":
        db.execute(
            "INSERT OR REPLACE INTO intel VALUES (?,?,?,?,?,?,?,?)",
            (
                safe_target,
                "IP",
                "Blocked (SOAR)",
                100,
                today,
                today,
                1,
                f"Blocked automatically via SOAR playbook {action_id}",
            ),
        )
        db.execute(
            "UPDATE alerts SET status='Investigating' WHERE source_ip=? AND status='New'",
            (safe_target,),
        )
        changes.append(f"Added {safe_target} to SOAR Blocklist (Risk 100)")

    elif playbook_id == "isolate_compromised_host" and safe_target != "unknown":
        inc_id = "INC-" + datetime.now(timezone.utc).strftime("%Y") + "-" + uuid.uuid4().hex[:4].upper()
        db.execute(
            "INSERT INTO incidents VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                inc_id,
                f"SOAR Quarantine — {safe_target}",
                "CRITICAL",
                "Contained",
                "SOAR Autonomous Containment",
                safe_target,
                "Multiple",
                json.dumps([{"time": ts, "label": f"Host {safe_target} quarantined by {action_id}"}]),
                f"Playbook executed for {safe_target}",
                f"Triggered from alert {alert_id or 'N/A'}",
                "Network isolation rule staged & audit logged.",
                "",
                ts,
                ts,
            ),
        )
        db.execute(
            "UPDATE alerts SET status='Investigating' WHERE destination=? AND status='New'",
            (safe_target,),
        )
        changes.append(f"Opened containment incident {inc_id} for host {safe_target}")

    elif playbook_id == "revoke_user_sessions" and safe_target != "unknown":
        db.execute(
            "UPDATE alerts SET status='Investigating' WHERE username=? AND status='New'",
            (safe_target,),
        )
        changes.append(f"Staged session revocation for identity {safe_target}")

    elif playbook_id == "mark_false_positive" and alert_id:
        db.execute("UPDATE alerts SET status='False Positive' WHERE id=?", (alert_id,))
        changes.append(f"Closed alert {alert_id} as False Positive")

    if alert_id and playbook_id != "mark_false_positive":
        db.execute("UPDATE alerts SET status='Investigating' WHERE id=? AND status='New'", (alert_id,))

    # Build SHA-256 tamper-evident hash chain entry ordered deterministically by rowid
    prev_rows = rows_fn("SELECT entry_hash FROM soar_audit ORDER BY rowid DESC LIMIT 1")
    prev_hash = prev_rows[0]["entry_hash"] if prev_rows else "GENESIS_0000000000000000"
    rendered_cmds = [cmd.format(target=safe_target) for cmd in pb["commands"]]
    payload_str = json.dumps(
        {
            "id": action_id,
            "timestamp": ts,
            "playbook_id": playbook_id,
            "target": safe_target,
            "alert_id": alert_id,
            "actor": actor,
            "changes": changes,
            "prev_hash": prev_hash,
        },
        sort_keys=True,
    )
    entry_hash = hashlib.sha256(payload_str.encode("utf-8")).hexdigest()

    db.execute(
        "INSERT INTO soar_audit VALUES (?,?,?,?,?,?,?,?,?,?)",
        (
            action_id,
            ts,
            playbook_id,
            pb["name"],
            safe_target,
            alert_id,
            actor,
            json.dumps(changes),
            prev_hash,
            entry_hash,
        ),
    )
    db.commit()

    return {
        "action_id": action_id,
        "timestamp": ts,
        "playbook_id": playbook_id,
        "playbook_name": pb["name"],
        "target": safe_target,
        "changes": changes,
        "commands": rendered_cmds,
        "audit_hash": entry_hash,
        "prev_hash": prev_hash,
    }
