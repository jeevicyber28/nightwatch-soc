import getpass
import os
import platform
import socket
import subprocess
from datetime import datetime, timezone

import psutil

HIGH_RISK_PORTS = {21, 22, 23, 445, 1433, 3306, 3389, 4444, 5555, 1337}
LOLBIN_NAMES = {"powershell.exe", "pwsh.exe", "certutil.exe", "bitsadmin.exe", "mshta.exe", "wscript.exe", "nc", "ncat"}


def collect_live_host_telemetry(limit_conns: int = 16, limit_procs: int = 12) -> dict:
    """
    Read-only live telemetry collector using psutil + host runtime checks.
    Captures genuine active TCP sockets, listening ports, process command lines,
    and host OS metadata without elevated privileges.
    """
    hostname = socket.gethostname()
    os_name = f"{platform.system()} {platform.release()}"
    current_user = getpass.getuser()
    now_iso = datetime.now(timezone.utc).isoformat()
    collected_events = []

    pid_name_map = {}
    suspicious_procs = []
    total_procs = 0

    for proc in psutil.process_iter(["pid", "name", "username", "cmdline"]):
        total_procs += 1
        try:
            info = proc.info
            pname = info.get("name") or "unknown"
            pid = info.get("pid")
            pid_name_map[pid] = pname
            cmdline_list = info.get("cmdline") or []
            cmd_str = " ".join(cmdline_list) if isinstance(cmdline_list, list) else str(cmdline_list)
            low_name = pname.lower()
            low_cmd = cmd_str.lower()

            is_flagged = False
            if low_name in LOLBIN_NAMES and any(
                k in low_cmd for k in ("-enc", "-encodedcommand", "downloadstring", "http://", "https://", "iex", "-urlcache")
            ):
                is_flagged = True

            if is_flagged or (len(suspicious_procs) < limit_procs and low_name in LOLBIN_NAMES and cmd_str):
                suspicious_procs.append(
                    {
                        "pid": pid,
                        "name": pname,
                        "user": info.get("username") or current_user,
                        "cmdline": (cmd_str or pname)[:240],
                        "flagged": is_flagged,
                    }
                )
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    for p in suspicious_procs[:limit_procs]:
        collected_events.append(
            {
                "timestamp": now_iso,
                "source_ip": "127.0.0.1",
                "destination_ip": "127.0.0.1",
                "username": p["user"],
                "hostname": hostname,
                "event_type": "process_execution",
                "action": "flagged" if p["flagged"] else "observed",
                "severity": "HIGH" if p["flagged"] else "LOW",
                "message": f"[Live Host PID {p['pid']}] {p['name']}: {p['cmdline']}",
                "country": "LOCAL",
                "port": None,
                "collector": "psutil_process",
            }
        )

    # Active inet sockets (listening + established external peers)
    seen_conns = set()
    conn_count = 0
    try:
        conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError):
        conns = []

    for c in conns:
        if conn_count >= limit_conns:
            break
        laddr = c.laddr
        raddr = c.raddr
        lport = laddr.port if laddr else None
        rip = raddr.ip if raddr else None
        rport = raddr.port if raddr else None
        proc_name = pid_name_map.get(c.pid, "system")

        # Prioritize outbound ESTABLISHED external connections and interesting listeners
        is_established = c.status == "ESTABLISHED" and rip and not rip.startswith("127.") and rip != "::1"
        is_listener = c.status == "LISTEN" and lport is not None
        if not (is_established or is_listener):
            continue

        sig = (c.status, rip or "0.0.0.0", rport or lport, proc_name)
        if sig in seen_conns:
            continue
        seen_conns.add(sig)
        conn_count += 1

        target_port = rport if is_established else lport
        sev = "MEDIUM" if (target_port in HIGH_RISK_PORTS and is_established) else "LOW"
        if is_established:
            msg = f"[Live Socket ESTABLISHED] {proc_name} (PID {c.pid or '?'}) -> {rip}:{rport} from local :{lport}"
        else:
            msg = f"[Live Listener] {proc_name} (PID {c.pid or '?'}) listening on port {lport}"

        collected_events.append(
            {
                "timestamp": now_iso,
                "source_ip": rip or (laddr.ip if laddr else "127.0.0.1"),
                "destination_ip": (laddr.ip if laddr else "127.0.0.1"),
                "username": current_user,
                "hostname": hostname,
                "event_type": "network_connection",
                "action": c.status.lower(),
                "severity": sev,
                "message": msg,
                "country": "LOCAL",
                "port": target_port,
                "collector": "psutil_socket",
            }
        )

    # Read safe non-privileged OS authentication/system tail if accessible
    os_log_samples = _collect_safe_os_logs(hostname, current_user, now_iso)
    collected_events.extend(os_log_samples)

    cpu_pct = psutil.cpu_percent(interval=0.05)
    mem_pct = psutil.virtual_memory().percent
    return {
        "hostname": hostname,
        "os": os_name,
        "cpu_percent": cpu_pct,
        "memory_percent": mem_pct,
        "total_processes_scanned": total_procs,
        "events": collected_events,
    }


def _collect_safe_os_logs(hostname: str, current_user: str, now_iso: str) -> list[dict]:
    events = []
    if platform.system() == "Linux":
        for path in ("/var/log/auth.log", "/var/log/secure"):
            if os.path.exists(path) and os.access(path, os.R_OK):
                try:
                    with open(path, "r", encoding="utf-8", errors="replace") as f:
                        lines = f.readlines()[-10:]
                    for ln in lines:
                        if ln.strip():
                            events.append(
                                {
                                    "timestamp": now_iso,
                                    "source_ip": "127.0.0.1",
                                    "destination_ip": "127.0.0.1",
                                    "username": current_user,
                                    "hostname": hostname,
                                    "event_type": "authentication" if "sshd" in ln or "sudo" in ln else "security_event",
                                    "action": "observed",
                                    "severity": "MEDIUM" if "Failed" in ln else "LOW",
                                    "message": ln.strip()[:260],
                                    "country": "LOCAL",
                                    "port": 22 if "sshd" in ln else None,
                                    "collector": "linux_auth_log",
                                }
                            )
                except OSError:
                    pass
    elif platform.system() == "Windows":
        try:
            proc = subprocess.run(
                ["wevtutil", "qe", "System", "/c:3", "/rd:true", "/f:text"],
                capture_output=True,
                text=True,
                timeout=1.8,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                chunks = [c.strip() for c in proc.stdout.split("Event[") if c.strip()][:2]
                for chunk in chunks:
                    one_line = " ".join(chunk.splitlines()[:6])[:240]
                    events.append(
                        {
                            "timestamp": now_iso,
                            "source_ip": "127.0.0.1",
                            "destination_ip": "127.0.0.1",
                            "username": current_user,
                            "hostname": hostname,
                            "event_type": "security_event",
                            "action": "observed",
                            "severity": "LOW",
                            "message": f"[Windows System Event] {one_line}",
                            "country": "LOCAL",
                            "port": None,
                            "collector": "windows_wevtutil",
                        }
                    )
        except Exception:
            pass
    return events
