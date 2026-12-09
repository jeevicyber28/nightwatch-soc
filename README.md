# 🛡️ Nightwatch SOC v3 — Tier-3 AI SIEM, Sigma Compiler, UEBA, PCAP & SOAR Platform

[![Live Demo](https://img.shields.io/badge/Live%20Demo-Online-3EE097?style=for-the-badge&logo=githubpages&logoColor=black)](https://jeevicyber28.github.io/nightwatch-soc/)
[![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Scikit-Learn](https://img.shields.io/badge/ML-IsolationForest%20%2B%20TF--IDF-F7931E?style=for-the-badge&logo=scikitlearn&logoColor=white)](https://scikit-learn.org/)
[![Pytest](https://img.shields.io/badge/Tests-15%20Passed-2EA44F?style=for-the-badge&logo=pytest&logoColor=white)](tests/test_nightwatch.py)
[![Zero Paid APIs](https://img.shields.io/badge/Cost-%240%20Offline%20%26%20Free--Tier-3EE097?style=for-the-badge)](#zero-cost-architecture)

> 🌐 **Interactive Live Demo:** [https://jeevicyber28.github.io/nightwatch-soc/](https://jeevicyber28.github.io/nightwatch-soc/)
> *(100% Free Forever · Full Flask Tier-3 Engine locally OR interactive browser engine on GitHub Pages)*

![Nightwatch SOC Kill-Chain Attack Graph](screenshots/kill-chain-graph.png)

---

## 🔥 Tier-3 Security Engineering Capabilities ($0 / Zero Paid APIs)

1. **Sigma YAML Rule Compiler & SQL Threat Hunter ([sigma_compiler.py](engine/sigma_compiler.py), [detections/sigma/](detections/sigma/)):**
   - Parses standard **Sigma YAML rules** (`selection_*`, `filter_*`, `|contains`, `|startswith`, `|endswith`, `|re`, `|all`, AST boolean `and`/`or`/`not`, `1 of`/`all of`) and compiles them simultaneously into Python runtime matchers **and parameterized SQLite `WHERE` clauses** (`COALESCE(...) LIKE LOWER(?)`, custom `REGEXP` SQLite UDF) with live execution in **Sigma Studio**.
2. **Pure-Python Binary `.pcap` Wire Dissector ([pcap_analyzer.py](engine/pcap_analyzer.py)):**
   - Parses real little/big-endian `libpcap` captures (`Ethernet II` / `VLAN 802.1Q` / `Raw IPv4` / `TCP` / `UDP` / `DNS` / `HTTP`) without requiring admin drivers or WinPcap. Detects **DNS Tunneling** via subdomain length + Shannon entropy (`>= 3.8` bits), **SYN Port Scans**, cleartext HTTP SQLi probes, and anomalous wire ports — both in Flask Python and in-browser JS `DataView` fallback!
3. **Stateful UEBA Entity Behavioral Baselines ([ueba.py](engine/ueba.py)):**
   - Tracks per-user & per-host activity distributions, peer-group volume **Z-scores (`±σ`)**, failure ratios, off-hours drift (`22:00–06:00 UTC`), distinct external IPs, and raises **`DET-UEBA-001`** on unseen-IP off-hours entity shifts.
4. **Unsupervised ML Anomaly Engine & MITRE TF-IDF RAG ([ai_engine.py](engine/ai_engine.py)):**
   - **10-Feature `IsolationForest`** (`scikit-learn`) catches obfuscated/zero-day payloads (`DET-ML-001`) with Shannon entropy + Z-score attributions.
   - **TF-IDF Cosine Similarity RAG** retrieves matching MITRE ATT&CK + NIST SP 800-61 containment playbooks & OS commands (`ufw`, `iptables`, Windows PowerShell).
   - Auto-detects **Local Ollama (`127.0.0.1:11434`)** if installed or session-only BYO free Groq/Gemini keys — and runs **100% offline at $0** otherwise.
5. **Kill-Chain Blast Radius Graph & Real-Time SSE Streaming ([graph.py](engine/graph.py), `/api/stream`):**
   - Renders interactive **Source IP → Identity → Victim Host → MITRE TTP** blast radius graphs on HTML5 Canvas while streaming live events/alerts/SOAR actions over HTTP Server-Sent Events (`EventSource`).
6. **Autonomous SOAR Playbooks with SHA-256 Hash-Chained Audit Trail ([soar.py](engine/soar.py)):**
   - Executes firewall blocklist, host isolation, and session revocation playbooks with tamper-evident `prev_hash -> entry_hash` SHA-256 chaining in SQLite `soar_audit`.
7. **Real Live Machine Telemetry Collector (`psutil`) + Multi-Format Raw Ingestion ([collectors.py](engine/collectors.py), [parser.py](engine/parser.py)):**
   - Read-only OS socket, port, process, and system telemetry scanner + auto-parsing for SSH `auth.log`, Apache/Nginx Combined Access Logs, JSON web telemetry, Firewall KV logs, and PowerShell execution lines.

| Sigma Compiler & Threat Hunter | Binary .PCAP Dissector & SOAR Audit |
| :---: | :---: |
| ![Sigma Studio](screenshots/sigma-studio.png) | ![PCAP Dissector](screenshots/pcap-soar.png) |

![UEBA Entity Baselines](screenshots/ueba-baselines.png)

---

## 📂 Project Structure

```text
nightwatch-soc/
├── index.html                   # Unified Tier-3 UI (Flask Live Mode + GitHub Pages Fallback)
├── dashboard/index.html         # Flask static view (verified byte-synced with index.html)
├── app.py                       # Flask Tier-3 API + SQLite + SSE Stream Broker
├── requirements.txt             # Zero-cost Python libraries (Flask, scikit-learn, psutil, PyYAML)
├── engine/
│   ├── ai_engine.py             # IsolationForest ML, Shannon entropy, TF-IDF RAG & AI Copilot
│   ├── sigma_compiler.py        # Sigma YAML AST + Parameterized SQLite Compiler
│   ├── pcap_analyzer.py         # Binary libpcap wire dissector & DNS tunneling detector
│   ├── ueba.py                  # Peer-group Z-score & per-entity behavioral baseline engine
│   ├── graph.py                 # Multi-entity Kill-Chain Attack Graph builder
│   ├── soar.py                  # SOAR Playbooks + SHA-256 hash-chained audit trail
│   ├── collectors.py            # Live host socket/process/OS log telemetry collector (psutil)
│   ├── intel.py                 # Free IOC classifier + Abuse.ch URLhaus / ip-api enrichment
│   ├── parser.py                # Multi-format SSH, Apache/Nginx, JSON, Firewall & Process parser
│   ├── normalize.py             # ECS-aligned normalizer
│   ├── detector.py              # YAML rule evaluator
│   ├── correlator.py            # Threshold, distinct port scan & kill-chain sequence correlator
│   └── main.py                  # Standalone CLI SIEM pipeline runner
├── detections/
│   ├── sigma/                   # Standard Sigma YAML rules compiled at startup
│   └── *.yml                    # Nightwatch YAML detection rules
├── red_team/                    # Safe RFC 5737 synthetic attack log drills
└── tests/
    └── test_nightwatch.py       # 15 unit & Flask Tier-3 integration tests
```

---

## 🚀 Quickstart & Verification

```bash
git clone https://github.com/jeevicyber28/nightwatch-soc.git
cd nightwatch-soc
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt

# 1. Run full automated verification (15 tests covering ML, Sigma, PCAP, UEBA, Graph, SOAR, Collector)
python -m pytest -v

# 2. Launch Nightwatch SOC Tier-3 Web Command Center
python app.py
# Open http://127.0.0.1:5000
```

---

## ⚠️ Ethical & Security Notice
All detections and host telemetry collectors operate strictly in read-only local mode. Synthetic red-team drills and `.pcap` attack captures use RFC 5737 TEST-NET ranges (`198.51.100.x`, `203.0.113.x`) exclusively for defensive engineering validation.
