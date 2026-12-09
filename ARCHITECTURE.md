# System Architecture — Nightwatch SOC v3 (Tier-3)

## Multi-Stage Dataflow
```mermaid
flowchart TD
    A[psutil Live Host / .PCAP Binary / Raw Multi-Format Logs] --> B[LogParser + PCAP Wire Dissector]
    B --> C[EventNormalizer ECS Schema]
    C --> D[YAML DetectionEngine + Sigma AST/SQL Compiler]
    C --> E[IsolationForest 10-Dim ML + Shannon Entropy]
    C --> F[UEBA Peer-Group & Entity Drift Engine]
    D --> G[CorrelationEngine + Kill-Chain Graph]
    E --> G
    F --> G
    G --> H[(SQLite soc.db + SSE Stream)]
    H --> I[MitreRagEngine + SocAiCopilot]
    H --> J[SOAR Playbook Runner + SHA-256 Audit Chain]
```

## Tier-3 Engines
- **Sigma Compiler (`engine/sigma_compiler.py`)**: Compiles standard Sigma YAML into in-memory AST matchers + allowlisted parameterized SQLite `WHERE` queries (with custom Python `REGEXP` UDF).
- **Binary `.pcap` Dissector (`engine/pcap_analyzer.py`)**: Pure-Python `struct` parser supporting Ethernet II / Raw IPv4, TCP SYN port scan counting, cleartext HTTP payload extraction, and DNS tunneling subdomain Shannon entropy analysis.
- **UEBA Baselines (`engine/ueba.py`)**: Computes peer-group volume Z-scores (`±σ`), active UTC hours, failure rates, and unseen external IP off-hours shifts.
- **Kill-Chain Graph (`engine/graph.py`) & SSE (`/api/stream`)**: Maps bipartite IP -> User -> Host -> MITRE Technique blast radii in real time over HTTP Server-Sent Events.
- **SOAR Audit Chain (`engine/soar.py`)**: Executes containment playbooks with `prev_hash -> entry_hash` SHA-256 tamper-evident ledger persistence.
