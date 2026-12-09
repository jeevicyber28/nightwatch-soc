import json
import os
import sys

# Ensure engine module directory is resolvable
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from ai_engine import BehavioralAnomalyModel
from correlator import CorrelationEngine
from detector import DetectionEngine
from ingest import LogIngestor
from normalize import EventNormalizer
from parser import LogParser

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG_DIR = os.path.join(BASE_DIR, "logs")
RULES_DIR = os.path.join(BASE_DIR, "detections")
ALERTS_FILE = os.path.join(BASE_DIR, "alerts", "alerts.json")


def run_pipeline(log_dir: str = LOG_DIR, rules_dir: str = RULES_DIR, alerts_file: str = ALERTS_FILE) -> list[dict]:
    ingestor = LogIngestor(log_dir)
    parser = LogParser()
    normalizer = EventNormalizer()
    detector = DetectionEngine(rules_dir)
    correlator = CorrelationEngine()
    ml_model = BehavioralAnomalyModel()

    alerts = []

    def process_stream(lines, forced_type=None):
        for line in lines:
            if not line.strip():
                continue
            src_type = forced_type
            if forced_type == "auth":
                parsed = parser.parse_auth(line)
            elif forced_type == "web":
                parsed = parser.parse_web(line)
            else:
                src_type, parsed = parser.parse_auto(line)

            normalized = normalizer.normalize(parsed, src_type) if src_type else None
            if not normalized:
                continue

            ml_eval = ml_model.score_event(normalized, recent_src_count=1)
            normalized["ml_score"] = ml_eval["score"]
            normalized["ml_reasons"] = ml_eval["reasons"]

            # Rule detections
            for match in detector.detect(normalized):
                correlated = correlator.process(match)
                if correlated:
                    alerts.append(correlated)

            # Sequence kill-chain correlations
            seq = correlator.process_event_sequence(normalized)
            if seq:
                alerts.append(seq)

            # Behavioral zero-day ML anomaly alert
            if ml_eval["is_anomaly"] and not detector.detect(normalized):
                alerts.append(
                    {
                        "rule_id": "DET-ML-001",
                        "title": "Behavioral ML Anomaly Detected",
                        "severity": "HIGH" if ml_eval["score"] >= 85 else "MEDIUM",
                        "mitre": {"tactic": "Defense Evasion", "technique": "T1027"},
                        "type": "ml_anomaly",
                        "ml_score": ml_eval["score"],
                        "ml_reasons": ml_eval["reasons"],
                        "event": normalized,
                    }
                )

    process_stream(ingestor.fetch_logs("auth.log"), "auth")
    process_stream(ingestor.fetch_logs("web_access.log"), "web")

    os.makedirs(os.path.dirname(alerts_file), exist_ok=True)
    with open(alerts_file, "w", encoding="utf-8") as f:
        json.dump(alerts, f, indent=2)
    return alerts


def main():
    print("[*] Starting Nightwatch SOC AI + Rule Detection Engine...")
    found = run_pipeline()
    for a in found:
        print(f"[!] ALERT [{a.get('severity')}]: {a.get('title')} ({a.get('rule_id')})")
    print(f"[*] Saved {len(found)} alerts to {ALERTS_FILE}")


if __name__ == "__main__":
    main()
