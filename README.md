# 🛡️ Nightwatch SOC v2 — AI-Powered Autonomous SIEM & IR Platform

[![Live Demo](https://img.shields.io/badge/Live%20Demo-Online-3EE097?style=for-the-badge&logo=githubpages&logoColor=black)](https://jeevicyber28.github.io/nightwatch-soc/)
[![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Scikit-Learn](https://img.shields.io/badge/ML-IsolationForest%20%2B%20TF--IDF-F7931E?style=for-the-badge&logo=scikitlearn&logoColor=white)](https://scikit-learn.org/)
[![Zero Paid APIs](https://img.shields.io/badge/Cost-%240%20Offline%20%26%20Free--Tier-3EE097?style=for-the-badge)](#zero-cost-ai-architecture)

> 🌐 **Interactive Live Demo:** [https://jeevicyber28.github.io/nightwatch-soc/](https://jeevicyber28.github.io/nightwatch-soc/)
> *(100% Free Forever · Runs locally with full scikit-learn ML & `psutil` Live Host Collector OR directly in the browser on GitHub Pages)*

![Nightwatch SOC Overview](screenshots/dashboard-alerts.png)

---

## 🧠 Why Nightwatch SOC v2 Is Different (Zero Fake Metrics, Real ML & Live Telemetry)

Unlike toy SIEM UIs with static counters or external paid GPT dependencies, **Nightwatch SOC v2** runs a complete, zero-cost defensive pipeline:

- **Unsupervised ML Anomaly Engine (`scikit-learn` `IsolationForest`):** Extracts 10 behavioral & statistical features per event (payload Shannon entropy, exploit token density, symbol ratio, RFC1918 vs external IP, port risk, off-hours deviation, source burst velocity) and scores `0–100` with human-readable feature attributions — catching zero-day obfuscated payloads even when static regex rules miss them (`DET-ML-001`).
- **TF-IDF MITRE ATT&CK RAG Triage Engine:** Vectorizes a structured MITRE + NIST SP 800-61 containment knowledge base via cosine similarity (`sklearn.feature_extraction.text.TfidfVectorizer`) to generate confidence levels, false-positive likelihoods, kill-chain reconstructions, and copy-ready **Linux UFW/iptables** & **Windows PowerShell** remediation commands.
- **AI SOC Analyst Copilot (Local ML+RAG + Optional Free Ollama / BYO Key):** Natural-language threat hunting (`POST /api/ai/ask`) grounded in parameterized SQLite queries (`?` bindings only). Works **$0 completely offline** out of the box, auto-detects **Local Ollama (`127.0.0.1:11434`)** if running, and optionally supports session-only free-tier Groq/Gemini keys without storing credentials on disk.
- **Real Live Host Collector (`psutil` + OS Logs):** `POST /api/collect/host` inspects actual live TCP sockets, listening ports, process command lines (`LOLBins` / encoded PowerShell), and system health (`DESKTOP` / Linux host telemetry) in read-only mode.
- **Multi-Format Raw Log Pipeline:** `POST /api/ingest/raw` automatically parses and normalizes **SSH/Auth syslog**, **Apache/Nginx Combined Access Logs**, **JSON web telemetry**, **Firewall KV logs (`SRC= DST= DPT=`)**, and **PowerShell/process execution lines**.
- **Zero-Cost Threat Intelligence (`engine/intel.py`):** Classifies RFC1918 private networks, RFC 5737 TEST-NET lab ranges, and optionally queries free keyless public feeds (**Abuse.ch URLhaus** & **ip-api.com Geo/ASN**) with graceful offline fallback.
- **100% Honest Database Telemetry:** No fake metric inflation; real dynamic hourly trend buckets, host risk inventory (`GET /api/hosts`), live rule enable/disable toggling (`PATCH /api/rules/<id>`), and downloadable Markdown/JSON IR reports (`GET /api/reports/export`).

![AI Investigation Triage Modal](screenshots/ai-triage-modal.png)

---

## 🏗️ Pipeline Architecture

```text
Live Host (psutil) / Raw Logs / Safe Drills
                  ↓
      Multi-Format LogParser (SSH · Nginx/Apache · JSON · Firewall · Process)
                  ↓
      EventNormalizer (ECS-Aligned Schema)
                  ↓
  ┌───────────────┴────────────────┐
  ▼                                ▼
YAML DetectionEngine        IsolationForest ML Model
(Stateless · Threshold ·    (10-Dim Feature Vector +
 Distinct Port Scan ·        Shannon Entropy + Z-Score
 Sequence Kill-Chain)        Feature Attributions)
  └───────────────┬────────────────┘
                  ▼
       SQLite Persistence + IOC Enrichment (Abuse.ch / RFC1918)
                  ↓
    AI SOC Copilot (MITRE TF-IDF RAG + Optional Local Ollama)
```

---

## 📂 Project Structure

```text
nightwatch-soc/
├── index.html                   # Unified AI SIEM UI (Live Flask + GitHub Pages fallback)
├── dashboard/index.html         # Flask static dashboard (verified byte-synced with index.html)
├── app.py                       # Flask REST API + SQLite + AI/ML/Host endpoints
├── requirements.txt             # Free open-source Python dependencies
├── engine/
│   ├── ai_engine.py             # IsolationForest ML, Shannon entropy, TF-IDF RAG & AI Copilot
│   ├── collectors.py            # Real live machine telemetry collector (psutil + OS logs)
│   ├── intel.py                 # Free IOC classifier + Abuse.ch URLhaus / ip-api enrichment
│   ├── parser.py                # Auto-detecting SSH, Apache/Nginx, JSON, Firewall & Process parser
│   ├── normalize.py             # Unified ECS event normalizer
│   ├── detector.py              # YAML rule evaluator (all/any/false-positive filtering)
│   ├── correlator.py            # Time-window threshold, distinct port scan & kill-chain correlator
│   ├── ingest.py                # Log file reader / stream tailer
│   └── main.py                  # Standalone CLI detection + ML pipeline runner
├── detections/
│   ├── brute_force.yml          # DET-AUTH-001 (T1110)
│   ├── sql_injection.yml        # DET-WEB-001  (T1190)
│   ├── suspicious_powershell.yml# DET-END-001  (T1059.001)
│   ├── port_scan.yml            # DET-NET-001  (T1046)
│   ├── privilege_escalation.yml # DET-IAM-001  (T1068)
│   └── insider_exfil.yml        # DET-INS-001  (T1048)
├── red_team/                    # Safe RFC 5737 synthetic attack log generators
└── tests/
    └── test_nightwatch.py       # 12 unit & Flask API integration tests
```

---

## 🚀 Getting Started Locally

### 1. Clone & Install

```bash
git clone https://github.com/jeevicyber28/nightwatch-soc.git
cd nightwatch-soc
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Run the Full Automated Verification Suite

```bash
python -m pytest -v
```

### 3. Run the CLI Log Pipeline or Start the Live AI SIEM Server

```bash
# Option A: Start Web SIEM Command Center + Live psutil Collector
python app.py
# Open http://127.0.0.1:5000

# Option B: Generate Red-Team Logs & Execute CLI Detection + ML Engine
python red_team/brute_force.py
python red_team/web_attack.py
python red_team/insider_threat.py
python -m engine.main
```

### Optional: Connect Free Local Ollama (Zero Cloud Cost)
If you run [Ollama](https://ollama.com/) locally (`ollama pull llama3.2`), Nightwatch automatically detects `http://127.0.0.1:11434` and enriches alert triages and Copilot hunts with grounded LLM narratives using your SQLite evidence.

---

## ⚠️ Ethical & Privacy Notice
All detection checks run locally. Live host collection uses read-only OS inspection (`psutil`). Red-team drills use reserved RFC 5737 (`198.51.100.x`, `203.0.113.x`) documentation ranges only. Never deploy external scans against unauthorized networks.
