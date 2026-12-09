import json
import re
from datetime import datetime, timezone


class LogParser:
    """Multi-format security log parser supporting SSH/Auth, JSON Web, Apache/Nginx CLF, Firewall/KV, and Process logs."""

    _AUTH_RE = re.compile(
        r"^([A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+.*?\s+"
        r"(Failed|Accepted)\s+password\s+for\s+(?:(?:invalid\s+)?user\s+)?"
        r"([\w.@+-]+)\s+from\s+([0-9A-Fa-f:\.]+)(?:\s+port\s+(\d+))?"
    )
    _SUDO_RE = re.compile(
        r"^([A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+sudo(?:\[\d+\])?:\s+([\w.@+-]+)\s*:.*?(COMMAND=.*)"
    )
    _APACHE_RE = re.compile(
        r'^(\S+)\s+\S+\s+(\S+)\s+\[([^\]]+)\]\s+"([A-Z]+)\s+([^\s"]+)[^"]*"\s+(\d{3})\s+\S+(?:\s+"[^"]*"\s+"([^"]*)")?'
    )
    _FW_RE = re.compile(r"\bSRC=([0-9A-Fa-f:\.]+)\b.*?\bDST=([0-9A-Fa-f:\.]+)\b.*?(?:\bDPT=(\d+))?")

    def parse_auth(self, line):
        clean = (line or "").strip()
        match = self._AUTH_RE.search(clean)
        if match:
            return {
                "timestamp": match.group(1),
                "action": match.group(2).lower(),
                "user": match.group(3),
                "src_ip": match.group(4),
                "port": int(match.group(5)) if match.group(5) else 22,
                "original_log": line,
            }
        sudo_match = self._SUDO_RE.search(clean)
        if sudo_match:
            return {
                "timestamp": sudo_match.group(1),
                "hostname": sudo_match.group(2),
                "action": "sudo",
                "user": sudo_match.group(3),
                "src_ip": "127.0.0.1",
                "command": sudo_match.group(4),
                "original_log": line,
            }
        return {"original_log": line, "error": "parse_error"}

    def parse_web(self, line):
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError:
            return {"original_log": line, "error": "json_error"}
        if not isinstance(parsed, dict):
            return {"original_log": line, "error": "json_error"}
        return parsed

    def parse_apache_web(self, line):
        match = self._APACHE_RE.search((line or "").strip())
        if not match:
            return {"original_log": line, "error": "apache_parse_error"}
        return {
            "ip": match.group(1),
            "user": "unknown" if match.group(2) == "-" else match.group(2),
            "timestamp": match.group(3),
            "method": match.group(4),
            "url": match.group(5),
            "status": int(match.group(6)),
            "user_agent": match.group(7) or "",
            "original_log": line,
        }

    def parse_auto(self, line):
        """Auto-detect log line format and return (source_type, parsed_dict)."""
        clean = (line or "").strip()
        if not clean:
            return None, {"original_log": line, "error": "empty_line"}

        if clean.startswith("{"):
            parsed = self.parse_web(clean)
            if "error" not in parsed:
                if parsed.get("event_type"):
                    return "generic", parsed
                if "url" in parsed or "method" in parsed:
                    return "web", parsed
                return "generic", parsed

        auth = self.parse_auth(clean)
        if "error" not in auth:
            if auth.get("action") == "sudo":
                return "privilege", auth
            return "auth", auth

        apache = self.parse_apache_web(clean)
        if "error" not in apache:
            return "web", apache

        fw = self._FW_RE.search(clean)
        if fw:
            return "network", {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "src_ip": fw.group(1),
                "destination_ip": fw.group(2),
                "port": int(fw.group(3)) if fw.group(3) else None,
                "action": "blocked" if "BLOCK" in clean.upper() or "DROP" in clean.upper() else "observed",
                "message": clean,
                "original_log": line,
            }

        low = clean.lower()
        if any(tok in low for tok in ("powershell", "cmd.exe", "certutil", "bitsadmin", "mshta", "wscript", "bash -i", "/bin/sh", "nc -e")):
            return "process", {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "src_ip": self._extract_ip(clean) or "127.0.0.1",
                "command": clean,
                "message": clean,
                "original_log": line,
            }

        if any(tok in low for tok in ("privilege", "administrators", "usermod", "visudo", "secedit", "4672")):
            return "privilege", {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "src_ip": self._extract_ip(clean) or "127.0.0.1",
                "action": "granted",
                "message": clean,
                "original_log": line,
            }

        return "generic", {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "src_ip": self._extract_ip(clean) or "unknown",
            "message": clean,
            "original_log": line,
        }

    @staticmethod
    def _extract_ip(text):
        m = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)
        return m.group(0) if m else None
