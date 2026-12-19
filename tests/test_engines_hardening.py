import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from engine.correlator import CorrelationEngine  # noqa: E402
from engine.detector import DetectionEngine  # noqa: E402
from engine.normalize import EventNormalizer  # noqa: E402


def test_detector_handles_invalid_regex_and_non_dict_fp():
    engine = DetectionEngine(rules_dir=None)
    engine.rules = [
        {
            "id": "BAD-RE",
            "title": "Malformed regex",
            "condition": {"field": "message", "pattern": "[unclosed"},
            "false_positives": ["not-a-dict", {"field": "message", "pattern": "[bad"}],
        },
        {
            "id": "GOOD-RE",
            "title": "Valid rule",
            "condition": {"field": "message", "pattern": "powershell"},
            "false_positives": ["ignored-string"],
        },
    ]
    matches = engine.detect({"message": "powershell -enc abc"})
    assert [m["rule_id"] for m in matches] == ["GOOD-RE"]


def test_normalizer_handles_non_numeric_web_status():
    normalizer = EventNormalizer()
    ev = normalizer.normalize({"status": "-", "method": "GET", "url": "/health"}, "web")
    assert ev is not None
    assert ev["details"]["status"] == 200
    assert ev["outcome"] == "success"


def test_correlator_ignores_blank_distinct_values_and_tracks_kill_chain():
    corr = CorrelationEngine()
    blank_alert = {
        "rule_id": "PORT-SCAN",
        "type": "distinct_threshold",
        "threshold_config": {"count": 2, "time_window": 60, "by_field": "src_ip", "distinct_field": "port"},
        "event": {"src_ip": "198.51.100.5", "port": "  "},
    }
    assert corr.process(blank_alert) is None
    assert corr.distinct_state == {}

    for _ in range(3):
        corr.process_event_sequence({"event_type": "authentication", "action": "failed", "src_ip": "203.0.113.10"})
    seq = corr.process_event_sequence({"event_type": "authentication", "action": "success", "src_ip": "203.0.113.10"})
    assert seq is not None
    assert seq["rule_id"] == "DET-AUTH-002"
