import time
from datetime import datetime

class CorrelationEngine:
    def __init__(self):
        # Store active state for threshold rules
        # Structure: { rule_id: { group_key: [timestamps] } }
        self.threshold_state = {}
        
        # Store recent high-risk alerts for sequence correlation
        # Structure: [ {alert, timestamp} ]
        self.alert_history = []

    def process(self, raw_alert):
        """
        Takes a raw alert (match) from Detector.
        Returns a "Correlated Alert" if a threshold or sequence is met.
        Otherwise triggers internal state updates.
        """
        rule_type = raw_alert.get('type')
        
        if rule_type == 'stateless':
            # Pass-through, but also store for sequence correlation
            self.alert_history.append({
                "alert": raw_alert,
                "timestamp": time.time()
            })
            return raw_alert

        elif rule_type == 'threshold':
            return self._process_threshold(raw_alert)

        return None

    def _process_threshold(self, alert):
        """
        Handles 'threshold' type rules using threshold_config (count, time_window, by_field).
        """
        rule_id = alert['rule_id']
        cfg = alert.get('threshold_config') or {}
        if not cfg and rule_id != 'DET-AUTH-001':
            return None

        threshold_count = int(cfg.get('count', 5))
        time_window = float(cfg.get('time_window', 300))
        by_field = cfg.get('by_field', 'src_ip')

        group_val = self._extract_field(alert.get('event', {}), by_field)
        if not group_val:
            return None

        key = f"{rule_id}|{group_val}"
        now = time.time()
        timestamps = [t for t in self.threshold_state.get(key, []) if now - t <= time_window]
        timestamps.append(now)

        if len(timestamps) >= threshold_count:
            self.threshold_state[key] = []
            correlated = dict(alert)
            if rule_id == 'DET-AUTH-001':
                correlated['title'] = "CONFIRMED Brute Force Attack"
                correlated['severity'] = "HIGH"
            correlated['correlation_notes'] = (
                f"{threshold_count}+ matching events for {by_field}={group_val} in {int(time_window)}s"
            )
            return correlated

        self.threshold_state[key] = timestamps
        return None

    @staticmethod
    def _extract_field(event, field_path):
        curr = event
        for part in str(field_path).split('.'):
            if isinstance(curr, dict):
                curr = curr.get(part)
            else:
                return None
        return curr
