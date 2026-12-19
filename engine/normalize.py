from datetime import datetime, timezone


class EventNormalizer:
    """
    Normalizes parsed events into a unified ECS-compatible SOC event schema:
        - event_type (authentication, web_traffic, web_request, process_execution, network_connection, privilege_change, system)
        - outcome (success, failure, observed)
        - action
        - user / username
        - src_ip / source_ip
        - destination_ip / hostname / port
        - timestamp (ISO 8601 when convertible)
        - message
        - details (dict)
    """

    def normalize(self, raw_event, source_type):
        if not raw_event or (isinstance(raw_event, dict) and "error" in raw_event):
            return None
        if source_type == "auth":
            return self._normalize_auth(raw_event)
        if source_type == "web":
            return self._normalize_web(raw_event)
        if source_type == "process":
            return self._normalize_process(raw_event)
        if source_type == "network":
            return self._normalize_network(raw_event)
        if source_type == "privilege":
            return self._normalize_privilege(raw_event)
        return self._normalize_generic(raw_event)

    def _normalize_auth(self, event):
        outcome = "failure" if event.get("action") in ("failed", "failure") else "success"
        user = event.get("user") or event.get("username") or "unknown"
        src_ip = event.get("src_ip") or event.get("source_ip") or "unknown"
        hostname = event.get("hostname") or "AUTH-HOST"
        port = event.get("port", 22)
        msg = event.get("original_log", "").strip() or f"SSH {event.get('action')} for user {user} from {src_ip}"
        return {
            "event_type": "authentication",
            "outcome": outcome,
            "action": "failed" if outcome == "failure" else "success",
            "user": user,
            "username": user,
            "src_ip": src_ip,
            "source_ip": src_ip,
            "destination_ip": event.get("destination_ip", "10.24.1.10"),
            "hostname": hostname,
            "port": port,
            "severity": "HIGH" if outcome == "failure" else "MEDIUM",
            "message": msg,
            "timestamp": event.get("timestamp") or datetime.now(timezone.utc).isoformat(),
            "details": {
                "raw_action": event.get("action"),
                "port": port,
            },
        }

    def _normalize_web(self, event):
        raw_status = event.get("status", 200)
        try:
            status = int(raw_status) if raw_status not in (None, "", "-") else 200
        except (TypeError, ValueError):
            status = 200
        url = event.get("url", "/")
        method = event.get("method", "GET")
        user_agent = event.get("user_agent", "")
        src_ip = event.get("ip") or event.get("src_ip") or event.get("source_ip") or "unknown"
        user = event.get("user") or event.get("username") or "unknown"
        details = {
            "method": method,
            "user_agent": user_agent,
            "url": url,
            "status": status,
        }
        return {
            "event_type": "web_traffic",
            "outcome": "success" if status < 400 else "failure",
            "action": "allowed" if status < 400 else "blocked",
            "user": user,
            "username": user,
            "src_ip": src_ip,
            "source_ip": src_ip,
            "destination_ip": event.get("destination_ip", "10.24.1.21"),
            "hostname": event.get("hostname", "WEB-01"),
            "port": event.get("port", 443),
            "severity": "MEDIUM" if status >= 400 else "LOW",
            "message": f"{method} {url} HTTP {status}" + (f" ({user_agent})" if user_agent else ""),
            "timestamp": event.get("timestamp") or datetime.now(timezone.utc).isoformat(),
            "details": details,
        }

    def _normalize_process(self, event):
        cmd = event.get("command") or event.get("message") or ""
        src_ip = event.get("src_ip") or event.get("source_ip") or "127.0.0.1"
        user = event.get("user") or event.get("username") or "unknown"
        return {
            "event_type": "process_execution",
            "outcome": "success",
            "action": event.get("action", "started"),
            "user": user,
            "username": user,
            "src_ip": src_ip,
            "source_ip": src_ip,
            "destination_ip": event.get("destination_ip", "127.0.0.1"),
            "hostname": event.get("hostname", "ENDPOINT-01"),
            "port": event.get("port"),
            "severity": event.get("severity", "HIGH"),
            "message": cmd,
            "timestamp": event.get("timestamp") or datetime.now(timezone.utc).isoformat(),
            "details": {"command": cmd, "url": cmd},
        }

    def _normalize_network(self, event):
        src_ip = event.get("src_ip") or event.get("source_ip") or "unknown"
        return {
            "event_type": "network_connection",
            "outcome": "observed",
            "action": event.get("action", "observed"),
            "user": event.get("user") or "unknown",
            "username": event.get("username") or "unknown",
            "src_ip": src_ip,
            "source_ip": src_ip,
            "destination_ip": event.get("destination_ip", "10.24.1.10"),
            "hostname": event.get("hostname", "NET-SENSOR"),
            "port": event.get("port"),
            "severity": event.get("severity", "MEDIUM"),
            "message": event.get("message") or f"Connection {src_ip} -> port {event.get('port')}",
            "timestamp": event.get("timestamp") or datetime.now(timezone.utc).isoformat(),
            "details": {"port": event.get("port"), "destination_ip": event.get("destination_ip")},
        }

    def _normalize_privilege(self, event):
        cmd = event.get("command") or event.get("message") or "Privilege change observed"
        src_ip = event.get("src_ip") or event.get("source_ip") or "127.0.0.1"
        user = event.get("user") or event.get("username") or "unknown"
        return {
            "event_type": "privilege_change",
            "outcome": "success",
            "action": event.get("action", "granted"),
            "user": user,
            "username": user,
            "src_ip": src_ip,
            "source_ip": src_ip,
            "destination_ip": event.get("destination_ip", "127.0.0.1"),
            "hostname": event.get("hostname", "IAM-HOST"),
            "port": event.get("port"),
            "severity": event.get("severity", "CRITICAL"),
            "message": cmd,
            "timestamp": event.get("timestamp") or datetime.now(timezone.utc).isoformat(),
            "details": {"command": cmd, "raw_action": event.get("action", "granted")},
        }

    def _normalize_generic(self, event):
        src_ip = event.get("src_ip") or event.get("source_ip") or event.get("ip") or "unknown"
        user = event.get("user") or event.get("username") or "unknown"
        msg = event.get("message") or event.get("original_log") or str(event)
        return {
            "event_type": event.get("event_type", "security_event"),
            "outcome": event.get("outcome", "observed"),
            "action": event.get("action", "observed"),
            "user": user,
            "username": user,
            "src_ip": src_ip,
            "source_ip": src_ip,
            "destination_ip": event.get("destination_ip", "10.24.1.10"),
            "hostname": event.get("hostname", "HOST-01"),
            "port": event.get("port"),
            "severity": event.get("severity", "LOW"),
            "message": msg,
            "timestamp": event.get("timestamp") or datetime.now(timezone.utc).isoformat(),
            "details": dict(event.get("details") or {"url": event.get("url", ""), "command": msg}),
        }
