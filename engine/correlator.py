from collections import deque
import time


class CorrelationEngine:
    """Stateful threshold + multi-stage kill-chain correlation engine."""

    _MAX_STATE_KEYS = 256
    _SEQUENCE_WINDOW = 300.0

    def __init__(self):
        self.threshold_state = {}
        self.distinct_state = {}
        self.recent_failures_by_ip = {}
        self._seen_failure_ids = deque(maxlen=1024)
        self.alert_history = []

    def process(self, raw_alert):
        """Evaluate threshold rules, sequence chains, or stateless alerts."""
        rule_type = raw_alert.get("type", "stateless")
        self._track_auth_sequence(raw_alert)

        if rule_type == "stateless":
            self.alert_history.append({"alert": raw_alert, "timestamp": time.time()})
            return raw_alert

        if rule_type == "threshold":
            return self._process_threshold(raw_alert)

        if rule_type == "distinct_threshold":
            return self._process_distinct_threshold(raw_alert)

        return None

    def _record_failure(self, src_ip, event_id=None, now=None):
        if event_id is not None:
            if event_id in self._seen_failure_ids:
                return
            self._seen_failure_ids.append(event_id)
        ts = time.time() if now is None else now
        hist = [t for t in self.recent_failures_by_ip.get(src_ip, []) if ts - t <= self._SEQUENCE_WINDOW]
        hist.append(ts)
        self.recent_failures_by_ip[src_ip] = hist
        if len(self.recent_failures_by_ip) > self._MAX_STATE_KEYS:
            stale = [
                ip for ip, entries in self.recent_failures_by_ip.items()
                if not entries or ts - entries[-1] > self._SEQUENCE_WINDOW
            ]
            for ip in stale:
                self.recent_failures_by_ip.pop(ip, None)

    def _prune_threshold_map(self, mapping, now, time_window):
        if len(mapping) <= self._MAX_STATE_KEYS:
            return
        stale = []
        for k, entries in mapping.items():
            if not entries:
                stale.append(k)
                continue
            last_ts = entries[-1][0] if isinstance(entries[-1], tuple) else entries[-1]
            if now - last_ts > time_window:
                stale.append(k)
        for k in stale:
            mapping.pop(k, None)

    def process_event_sequence(self, normalized_event):
        """Detect cross-event attack sequences such as Failed Logins -> Successful Login."""
        ev_type = normalized_event.get("event_type")
        src_ip = normalized_event.get("src_ip") or normalized_event.get("source_ip")
        action = normalized_event.get("action") or (normalized_event.get("details") or {}).get("raw_action")
        if not src_ip or src_ip == "unknown" or ev_type != "authentication":
            return None

        now = time.time()
        hist = [t for t in self.recent_failures_by_ip.get(src_ip, []) if now - t <= self._SEQUENCE_WINDOW]
        if action in ("failed", "failure"):
            self._record_failure(src_ip, event_id=normalized_event.get("event_id"), now=now)
            return None

        if action in ("success", "accepted") and len(hist) >= 3:
            self.recent_failures_by_ip[src_ip] = []
            return {
                "rule_id": "DET-AUTH-002",
                "title": "CONFIRMED Account Compromise (Kill-Chain Sequence)",
                "severity": "CRITICAL",
                "mitre": {"tactic": "Defense Evasion / Initial Access", "technique": "T1078"},
                "type": "sequence",
                "correlation_notes": f"{len(hist)} failed logins from {src_ip} followed by successful authentication within 5m",
                "event": normalized_event,
            }
        return None

    def _track_auth_sequence(self, raw_alert):
        ev = raw_alert.get("event") or {}
        if ev.get("event_type") == "authentication":
            action = (ev.get("details") or {}).get("raw_action") or ev.get("action")
            src_ip = ev.get("src_ip") or ev.get("source_ip")
            if src_ip and src_ip != "unknown" and action in ("failed", "failure"):
                self._record_failure(src_ip, event_id=ev.get("event_id"))

    def _process_threshold(self, alert):
        rule_id = alert["rule_id"]
        cfg = alert.get("threshold_config") or {}
        if not cfg and rule_id != "DET-AUTH-001":
            return None

        try:
            threshold_count = int(cfg.get("count", 5))
            time_window = float(cfg.get("time_window", 300))
        except (TypeError, ValueError):
            return None
        if threshold_count <= 0 or time_window <= 0:
            return None

        by_field = cfg.get("by_field", "src_ip")
        group_val = self._extract_field(alert.get("event", {}), by_field)
        if not group_val:
            return None

        key = f"{rule_id}|{group_val}"
        now = time.time()
        timestamps = [t for t in self.threshold_state.get(key, []) if now - t <= time_window]
        timestamps.append(now)

        if len(timestamps) >= threshold_count:
            self.threshold_state[key] = []
            correlated = dict(alert)
            if rule_id == "DET-AUTH-001":
                correlated["title"] = "CONFIRMED Brute Force Attack"
                correlated["severity"] = "HIGH"
            correlated["correlation_notes"] = (
                f"{threshold_count}+ matching events for {by_field}={group_val} in {int(time_window)}s"
            )
            return correlated

        self.threshold_state[key] = timestamps
        self._prune_threshold_map(self.threshold_state, now, time_window)
        return None

    def _process_distinct_threshold(self, alert):
        rule_id = alert["rule_id"]
        cfg = alert.get("threshold_config") or {}
        try:
            threshold_count = int(cfg.get("count", 8))
            time_window = float(cfg.get("time_window", 120))
        except (TypeError, ValueError):
            return None
        if threshold_count <= 0 or time_window <= 0:
            return None

        by_field = cfg.get("by_field", "src_ip")
        distinct_field = cfg.get("distinct_field", "port")

        group_val = self._extract_field(alert.get("event", {}), by_field)
        distinct_val = self._extract_field(alert.get("event", {}), distinct_field)
        if not group_val or distinct_val is None or str(distinct_val).strip() == "":
            return None

        key = f"{rule_id}|{group_val}"
        now = time.time()
        records = [(ts, val) for ts, val in self.distinct_state.get(key, []) if now - ts <= time_window]
        records.append((now, str(distinct_val)))
        distinct_vals = {val for _, val in records}

        if len(distinct_vals) >= threshold_count:
            self.distinct_state[key] = []
            correlated = dict(alert)
            correlated["correlation_notes"] = (
                f"{len(distinct_vals)} distinct {distinct_field} targets from {by_field}={group_val} in {int(time_window)}s"
            )
            return correlated

        self.distinct_state[key] = records
        self._prune_threshold_map(self.distinct_state, now, time_window)
        return None

    @staticmethod
    def _extract_field(event, field_path):
        curr = event
        for part in str(field_path).split("."):
            if isinstance(curr, dict):
                curr = curr.get(part)
            else:
                return None
        return curr
