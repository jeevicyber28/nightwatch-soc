import socket
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import app as soc_app  # noqa: E402
from engine.ai_engine import BehavioralAnomalyModel, MitreRagEngine  # noqa: E402
from engine.correlator import CorrelationEngine  # noqa: E402
from engine.detector import DetectionEngine  # noqa: E402
from engine.normalize import EventNormalizer  # noqa: E402
from engine.parser import LogParser  # noqa: E402
from engine.pcap_analyzer import build_sample_attack_pcap, dissect_pcap_bytes  # noqa: E402
from engine.sigma_compiler import compile_sigma_rule  # noqa: E402


class TestLogEngine:
    def test_auth_parser_supports_double_space_day_and_dotted_usernames(self):
        parser = LogParser()
        line = "Dec  9 11:30:00 auth-01 sshd[4102]: Failed password for invalid user j.smith-ops from 203.0.113.44 port 55112 ssh2"
        parsed = parser.parse_auth(line)
        assert parsed["timestamp"] == "Dec  9 11:30:00"
        assert parsed["action"] == "failed"
        assert parsed["user"] == "j.smith-ops"
        assert parsed["src_ip"] == "203.0.113.44"

    def test_web_parser_rejects_non_dict_json(self):
        parser = LogParser()
        assert parser.parse_web("123")["error"] == "json_error"
        assert parser.parse_web("[1, 2, 3]")["error"] == "json_error"
        ok = parser.parse_web('{"ip": "10.0.0.5", "url": "/login", "status": 401}')
        assert ok["ip"] == "10.0.0.5"

    def test_parser_multi_format_apache_and_auto_detection(self):
        parser = LogParser()
        src1, p1 = parser.parse_auto(
            '185.220.101.4 - - [09/Dec/2026:14:20:01 +0000] "GET /login?id=1 HTTP/1.1" 403 421 "-" "sqlmap/1.7"'
        )
        assert src1 == "web"
        assert p1["ip"] == "185.220.101.4"
        assert p1["status"] == 403

        src2, p2 = parser.parse_auto("powershell.exe -enc SQBFAFgA downloadstring")
        assert src2 == "process"
        assert "powershell" in p2["command"]

    def test_detector_and_correlator_threshold_and_false_positive(self):
        detector = DetectionEngine(str(ROOT / "detections"))
        correlator = CorrelationEngine()
        normalizer = EventNormalizer()
        parser = LogParser()

        for _ in range(4):
            ev = normalizer.normalize(
                parser.parse_auth("Dec  9 11:31:00 h sshd[1]: Failed password for admin from 198.51.100.8 port 22"),
                "auth",
            )
            matches = detector.detect(ev)
            assert len(matches) == 1
            assert correlator.process(matches[0]) is None

        ev5 = normalizer.normalize(
            parser.parse_auth("Dec  9 11:31:10 h sshd[1]: Failed password for admin from 198.51.100.8 port 22"),
            "auth",
        )
        m5 = detector.detect(ev5)[0]
        raw_title_before = m5["title"]
        alert = correlator.process(m5)
        assert alert is not None
        assert alert["rule_id"] == "DET-AUTH-001"
        assert alert["title"] == "CONFIRMED Brute Force Attack"
        assert m5["title"] == raw_title_before

        sqli_ev = normalizer.normalize(
            {"ip": "185.220.101.4", "url": "/search?q=1 UNION SELECT password FROM users", "status": 403},
            "web",
        )
        assert any(m["rule_id"] == "DET-WEB-001" for m in detector.detect(sqli_ev))

        whitelisted = normalizer.normalize(
            {"ip": "10.0.0.2", "url": "/health?test_sql_param=union+select+1", "status": 200},
            "web",
        )
        assert detector.detect(whitelisted) == []

    def test_ml_anomaly_and_mitre_rag_engines(self):
        ml = BehavioralAnomalyModel()
        benign = ml.score_event(
            {
                "source_ip": "10.24.1.15",
                "event_type": "web_request",
                "action": "allowed",
                "port": 443,
                "timestamp": "2026-12-09T14:00:00+00:00",
                "message": "GET /dashboard/overview HTTP 200",
            },
            recent_src_count=1,
        )
        outlier = ml.score_event(
            {
                "source_ip": "198.51.100.88",
                "event_type": "process_execution",
                "action": "blocked",
                "port": 4444,
                "timestamp": "2026-12-09T03:15:00+00:00",
                "message": "powershell.exe -enc SQBFAFgAKABOAGUAdwAtAE8AYgBqAGUAYwB0ACAATgBlAHQALgBXAGUAYgBDAGwAaQBlAG4AdAApACkA==",
            },
            recent_src_count=9,
        )
        assert benign["score"] < 55
        assert outlier["score"] >= 75
        assert outlier["is_anomaly"] is True
        assert len(outlier["reasons"]) >= 1

        rag = MitreRagEngine()
        ps_hits = rag.retrieve("encoded powershell base64 download execution", top_k=2)
        assert ps_hits[0]["technique_id"] == "T1059.001"
        assert ps_hits[0]["similarity"] > 0.1

    def test_sigma_ast_and_sql_compiler(self):
        sigma_yaml = """
title: Encoded PowerShell Test
id: SIGMA-TEST-1
tags:
  - attack.execution
  - attack.t1059.001
detection:
  selection:
    CommandLine|contains|all:
      - powershell
      - -enc
  filter:
    CommandLine|contains: signed-safe
  condition: selection and not filter
level: high
"""
        compiled = compile_sigma_rule(sigma_yaml)
        assert compiled["mitre"]["technique"] == "T1059.001"
        assert compiled["matcher"]({"message": "powershell.exe -enc AAAA"}) is True
        assert compiled["matcher"]({"message": "powershell.exe -enc AAAA signed-safe"}) is False
        assert "LIKE LOWER(?)" in compiled["sql_where"]
        assert len(compiled["sql_params"]) == 3

    def test_binary_pcap_dissector_extracts_dns_tunneling_and_syn_scan(self):
        raw = build_sample_attack_pcap()
        parsed = dissect_pcap_bytes(raw)
        assert parsed["packet_count"] == 12
        assert parsed["protocol_breakdown"]["TCP"] == 11
        assert parsed["protocol_breakdown"]["UDP"] == 1
        finding_types = {f["type"] for f in parsed["findings"]}
        assert "DNS Tunneling" in finding_types
        assert "SYN Port Scan" in finding_types


@pytest.fixture()
def client(tmp_path):
    db_file = tmp_path / "test_soc.db"
    soc_app.app.config["TESTING"] = True
    soc_app.app.config["DB_PATH"] = str(db_file)
    soc_app.init_db()
    with soc_app.app.test_client() as test_client:
        yield test_client


class TestNightwatchApi:
    def test_summary_rules_intel_and_mitre_endpoints(self, client):
        summary = client.get("/api/summary")
        assert summary.status_code == 200
        assert summary.get_json()["events"] == 6
        assert len(client.get("/api/rules").get_json()) >= 12
        assert len(client.get("/api/intel?q=185.220").get_json()) >= 1
        assert len(client.get("/api/mitre").get_json()) >= 1

    def test_alert_and_incident_validation_and_404_handling(self, client):
        bad_alert = client.patch("/api/alerts/ALT-MISSING", json={"status": "Resolved"})
        assert bad_alert.status_code == 404

        invalid_json_alert = client.patch("/api/alerts/ALT-2401", data="not-json", content_type="application/json")
        assert invalid_json_alert.status_code == 400

        ok_alert = client.patch("/api/alerts/ALT-2401", json={"status": "Investigating"})
        assert ok_alert.status_code == 200

        bad_ingest = client.post("/api/events", data="[1,2]", content_type="application/json")
        assert bad_ingest.status_code == 400

        inc_res = client.post("/api/incidents", json={"title": "Test triage incident", "severity": "HIGH"})
        assert inc_res.status_code == 201
        inc_id = inc_res.get_json()["id"]

        assert client.patch(f"/api/incidents/{inc_id}", json={"status": "Resolved"}).status_code == 200
        assert client.patch("/api/incidents/INC-MISSING", json={"status": "Resolved"}).status_code == 404

    def test_detections_for_sqli_harmless_hyphens_and_port_scan(self, client):
        harmless = client.post(
            "/api/events",
            json={
                "source_ip": "10.1.2.3",
                "event_type": "web_request",
                "action": "allowed",
                "message": "GET /api/user--profile?tab=overview",
            },
        )
        assert harmless.status_code == 201
        assert harmless.get_json()["alerts"] == []

        sqli = client.post(
            "/api/events",
            json={
                "source_ip": "10.1.2.4",
                "event_type": "web_request",
                "action": "blocked",
                "message": "GET /search?q=1 UNION SELECT password FROM users",
            },
        )
        assert sqli.status_code == 201
        assert len(sqli.get_json()["alerts"]) == 1

        scan_alerts = []
        for port in range(8001, 8009):
            resp = client.post(
                "/api/events",
                json={
                    "source_ip": "198.51.100.77",
                    "event_type": "network_connection",
                    "action": "observed",
                    "port": port,
                    "message": f"SYN probe to port {port}",
                },
            )
            assert resp.status_code == 201
            scan_alerts.extend(resp.get_json()["alerts"])
        assert len(scan_alerts) == 1

    def test_brute_force_zero_day_ml_and_cred_dump_simulations(self, client):
        res = client.post("/api/simulate", json={"type": "brute_force"})
        assert res.status_code == 200
        assert res.get_json()["generated"] >= 1

        ml_res = client.post("/api/simulate", json={"type": "zero_day_ml"})
        assert ml_res.status_code == 200
        assert ml_res.get_json()["generated"] >= 1

        cred_res = client.post("/api/simulate", json={"type": "cred_dump"})
        assert cred_res.status_code == 200
        assert cred_res.get_json()["generated"] >= 1

    def test_raw_log_ingestion_and_live_host_collector(self, client):
        raw_payload = "\n".join(
            [
                '185.220.101.4 - - [09/Dec/2026:14:20:01 +0000] "GET /products?id=1 UNION SELECT password FROM users HTTP/1.1" 403 512 "-" "sqlmap"',
                "powershell.exe -NoP -enc SQBFAFgAKABOAGUAdwAtAE8AYgBqAGUAYwB0ACAATgBlAHQALgBXAGUAYgBDAGwAaQBlAG4AdAApACkA== downloadstring",
            ]
        )
        ingest_resp = client.post("/api/ingest/raw", json={"logs": raw_payload})
        assert ingest_resp.status_code == 201
        body = ingest_resp.get_json()
        assert body["ingested"] == 2
        assert body["alerts_triggered"] >= 2

        host_resp = client.post("/api/collect/host", json={})
        assert host_resp.status_code == 201
        hdata = host_resp.get_json()
        assert hdata["hostname"] == socket.gethostname()
        assert hdata["total_processes_scanned"] > 0
        assert hdata["events_ingested"] >= 1

    def test_ai_triage_ask_hosts_intel_rule_toggle_and_export(self, client):
        triage = client.post("/api/ai/triage", json={"alert_id": "ALT-2403", "backend": "local-ml-rag"})
        assert triage.status_code == 200
        tdata = triage.get_json()
        assert tdata["alert_id"] == "ALT-2403"
        assert tdata["ml_analysis"]["score"] >= 70
        assert len(tdata["remediation_commands"]) == 2
        assert len(tdata["containment_steps"]) >= 1

        ask = client.post("/api/ai/ask", json={"question": "Show critical threats on WS-042", "backend": "local-ml-rag"})
        assert ask.status_code == 200
        assert len(ask.get_json()["matched_alerts"]) >= 1

        hosts = client.get("/api/hosts")
        assert hosts.status_code == 200
        assert any(h["hostname"] == "WS-042" for h in hosts.get_json())

        intel = client.post("/api/intel/enrich", json={"indicator": "198.51.100.44", "allow_network": False})
        assert intel.status_code == 200
        assert intel.get_json()["reputation"] == "Lab Simulator"

        toggle = client.patch("/api/rules/DET-NET-002", json={"enabled": False})
        assert toggle.status_code == 200

        md = client.get("/api/reports/export?format=md")
        assert md.status_code == 200
        assert "Nightwatch SOC" in md.get_data(as_text=True)

    def test_tier3_sigma_hunt_pcap_ueba_graph_and_soar_audit_chain(self, client):
        sigma_rules = client.get("/api/sigma/rules")
        assert sigma_rules.status_code == 200
        assert len(sigma_rules.get_json()) >= 4

        hunt = client.post(
            "/api/sigma/compile",
            json={"yaml": sigma_rules.get_json()[0]["raw_yaml"], "execute": True},
        )
        assert hunt.status_code == 200
        assert hunt.get_json()["match_count"] >= 1

        pcap_res = client.post("/api/pcap/analyze", json={"sample": True})
        assert pcap_res.status_code == 201
        pdata = pcap_res.get_json()
        assert pdata["packet_count"] == 12
        assert pdata["alerts_triggered"] >= 1

        ueba = client.get("/api/ueba/entities")
        assert ueba.status_code == 200
        udata = ueba.get_json()
        assert udata["summary"]["total_entities"] >= 3
        assert any(u["entity"] == "j.smith" for u in udata["users"])

        graph = client.get("/api/graph")
        assert graph.status_code == 200
        gdata = graph.get_json()
        assert gdata["stats"]["total_nodes"] >= 5
        assert gdata["stats"]["total_edges"] >= 4

        soar1 = client.post(
            "/api/soar/execute",
            json={"playbook_id": "block_ip_perimeter", "target": "185.220.101.4", "alert_id": "ALT-2402"},
        )
        assert soar1.status_code == 201
        h1 = soar1.get_json()["audit_hash"]

        soar2 = client.post(
            "/api/soar/execute",
            json={"playbook_id": "isolate_compromised_host", "target": "WS-042", "alert_id": "ALT-2401"},
        )
        assert soar2.status_code == 201
        assert soar2.get_json()["prev_hash"] == h1

        audit = client.get("/api/soar/audit").get_json()
        assert len(audit) == 2

    def test_dashboard_and_root_index_stay_in_sync(self):
        root_html = (ROOT / "index.html").read_text(encoding="utf-8")
        dash_html = (ROOT / "dashboard" / "index.html").read_text(encoding="utf-8")
        assert root_html == dash_html
