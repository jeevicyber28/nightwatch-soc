import os
import re
import yaml


class DetectionEngine:
    """YAML rule evaluation engine supporting stateless, threshold, composite any/all, and FP suppression."""

    def __init__(self, rules_dir):
        self.rules = self._load_rules(rules_dir)

    def _load_rules(self, rules_dir):
        rules = []
        if not rules_dir or not os.path.exists(rules_dir):
            return rules

        for filename in sorted(os.listdir(rules_dir)):
            if filename.endswith(".yml") or filename.endswith(".yaml"):
                with open(os.path.join(rules_dir, filename), "r", encoding="utf-8") as f:
                    try:
                        rule = yaml.safe_load(f)
                        if isinstance(rule, dict) and rule.get("id"):
                            rules.append(rule)
                    except yaml.YAMLError as e:
                        print(f"Error loading rule {filename}: {e}")
        return rules

    def detect(self, event):
        matches = []
        for rule in self.rules:
            if rule.get("enabled", True) is False:
                continue
            if self._evaluate_condition(rule.get("condition"), event):
                if not self._is_false_positive(rule.get("false_positives", []), event):
                    matches.append(
                        {
                            "rule_id": rule["id"],
                            "title": rule["title"],
                            "severity": rule.get("severity", "MEDIUM"),
                            "mitre": rule.get("mitre", {}),
                            "type": rule.get("type", "stateless"),
                            "threshold_config": rule.get("threshold_config", {}),
                            "description": rule.get("description", ""),
                            "event": event,
                        }
                    )
        return matches

    def _evaluate_condition(self, condition, event):
        if not condition or not isinstance(condition, dict):
            return False

        if "all" in condition and isinstance(condition["all"], list):
            return all(self._evaluate_condition(sub, event) for sub in condition["all"])

        if "any" in condition and isinstance(condition["any"], list):
            return any(self._evaluate_condition(sub, event) for sub in condition["any"])

        cond_event_type = condition.get("event_type")
        if cond_event_type:
            allowed = cond_event_type if isinstance(cond_event_type, list) else [cond_event_type]
            if event.get("event_type") not in allowed:
                return False

        field = condition.get("field")
        fields = condition.get("fields")
        pattern = condition.get("pattern")

        if fields and pattern:
            for fpath in fields:
                value = self._get_field_value(event, fpath)
                if value is not None and self._safe_search(pattern, value):
                    return True
            return False

        if field and pattern:
            value = self._get_field_value(event, field)
            if value is not None and self._safe_search(pattern, value):
                return True
            return False

        if cond_event_type and not field and not fields:
            return True

        return False

    def _get_field_value(self, event, field_path):
        curr = event
        for p in str(field_path).split("."):
            if isinstance(curr, dict):
                curr = curr.get(p)
            else:
                return None
        return curr

    @staticmethod
    def _safe_search(pattern, value) -> bool:
        try:
            return bool(re.search(str(pattern), str(value), re.IGNORECASE))
        except re.error:
            return False

    def _is_false_positive(self, fps, event):
        if not fps:
            return False
        for fp in fps:
            if not isinstance(fp, dict):
                continue
            field = fp.get("field")
            pattern = fp.get("pattern")
            if not field or not pattern:
                continue
            value = self._get_field_value(event, field)
            if value is not None and self._safe_search(pattern, value):
                return True
        return False
