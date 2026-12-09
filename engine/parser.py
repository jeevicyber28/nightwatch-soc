import re
import json

class LogParser:
    """
    Pure parsing logic. Converts raw strings to dictionaries.
    """
    
    def parse_auth(self, line):
        # Jan  9 21:15:00 sshd[1234]: Failed password for user j.smith from 192.168.1.10 ...
        pattern = (
            r"^([A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+.*?\s+"
            r"(Failed|Accepted)\s+password\s+for\s+(?:(?:invalid\s+)?user\s+)?"
            r"([\w.@+-]+)\s+from\s+([0-9A-Fa-f:\.]+)"
        )
        match = re.search(pattern, line.strip())
        if match:
            return {
                "timestamp": match.group(1),
                "action": match.group(2).lower(),  # failed or accepted
                "user": match.group(3),
                "src_ip": match.group(4),
                "original_log": line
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
