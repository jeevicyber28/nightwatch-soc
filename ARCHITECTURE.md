# System Architecture — Nightwatch SOC v2

## High-Level Dataflow
```mermaid
flowchart TD
    A[psutil Live Collector / Raw Logs / Drills] --> B[LogParser Multi-Format Auto-Detect]
    B --> C[EventNormalizer ECS Schema]
    C --> D[DetectionEngine YAML Rules]
    C --> E[BehavioralAnomalyModel IsolationForest + Entropy]
    D --> F[CorrelationEngine Threshold + Sequence]
    E --> F
    F --> G[(SQLite soc.db)]
    G --> H[SocAiCopilot: MITRE TF-IDF RAG + Optional Ollama]
    G --> I[REST API & Tactical Web UI]
```

## Core Subsystems

### 1. Multi-Format Ingestion (`engine/parser.py`, `engine/normalize.py`, `engine/collectors.py`)
- **`LogParser.parse_auto()`**: Auto-detects JSON web telemetry, Apache/Nginx Combined Access Logs, OpenSSH `auth.log`, `sudo` logs, Linux/firewall `SRC= DST= DPT=` lines, and endpoint PowerShell/LOLBin execution traces.
- **`collect_live_host_telemetry()`**: Uses `psutil` to snapshot live TCP/UDP sockets, listening ports, process command lines, and safe OS event tail into normalized events.

### 2. Dual Detection Layer (`engine/detector.py`, `engine/correlator.py`, `engine/ai_engine.py`)
- **Rule & Correlation Layer**: Evaluates YAML detection rules (`DET-AUTH-001`, `DET-WEB-001`, `DET-END-001`, `DET-NET-001`, `DET-IAM-001`, `DET-INS-001`), sliding-window thresholds, distinct target counting, false-positive filtering, and multi-stage sequences (`DET-AUTH-002` brute force followed by login success).
- **Unsupervised ML Layer (`BehavioralAnomalyModel`)**: Uses `scikit-learn` `StandardScaler` + `IsolationForest` across 10 telemetry features with Shannon entropy boost and per-feature attribution explanations (`DET-ML-001`).

### 3. AI Analyst & Retrieval Layer (`MitreRagEngine`, `SocAiCopilot`, `engine/intel.py`)
- **TF-IDF MITRE RAG**: Computes cosine similarity across MITRE ATT&CK / NIST SP 800-61 containment playbooks.
- **Natural-Language Hunt & Triage**: Parameterized SQLite query extraction combined with MITRE guidance and OS firewall remediation commands; integrates free local Ollama HTTP when active or session-only BYO free cloud API keys.
- **IOC Enrichment (`enrich_indicator`)**: Separates RFC1918 & RFC 5737 lab ranges from public indicators before optional keyless queries to Abuse.ch URLhaus & ip-api.com.
