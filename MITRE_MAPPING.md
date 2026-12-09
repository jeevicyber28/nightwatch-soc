# MITRE ATT&CK Mapping — Nightwatch SOC v3

| Rule / Sigma ID | Detection Name | Tactic | Technique | Severity | Engine Layer |
|-----------------|----------------|--------|-----------|----------|--------------|
| `DET-AUTH-001` | Brute Force | Credential Access (`TA0006`) | `T1110` Brute Force | HIGH | Threshold Correlation |
| `DET-AUTH-002` | Account Compromise | Defense Evasion / Initial Access | `T1078` Valid Accounts | CRITICAL | Sequence Kill-Chain |
| `DET-WEB-001` | SQL Injection | Initial Access (`TA0001`) | `T1190` Exploit Public-Facing App | HIGH | Stateless YAML + Regex |
| `DET-END-001` | Suspicious PowerShell | Execution (`TA0002`) | `T1059.001` PowerShell | HIGH | Stateless YAML + Collector |
| `SIGMA-PS-001` | Encoded PowerShell Cradle | Execution (`TA0002`) | `T1059.001` PowerShell | HIGH | Compiled Sigma YAML -> SQL |
| `SIGMA-CRED-001` | Credential Dumping LOLBins | Credential Access (`TA0006`) | `T1003` OS Credential Dumping | CRITICAL | Compiled Sigma YAML -> SQL |
| `DET-NET-001` | Port Scan / PCAP SYN Scan | Discovery (`TA0007`) | `T1046` Network Service Scanning | MEDIUM | Distinct Port Window + PCAP |
| `DET-IAM-001` | Privilege Escalation | Privilege Escalation (`TA0004`) | `T1068` PrivEsc | CRITICAL | Stateless YAML |
| `DET-INS-001` | Insider Exfiltration Risk | Exfiltration (`TA0010`) | `T1048` Exfiltration / DNS Tunnel | HIGH | YAML + PCAP DNS Entropy |
| `DET-NET-002` | Suspicious IP / C2 | Command & Control (`TA0011`) | `T1071` Application Layer Protocol | HIGH | Free IOC + SOAR Blocklist |
| `DET-UEBA-001` | UEBA Entity Drift | Defense Evasion | `T1078` Valid Accounts | HIGH | Stateful Peer & IP Baseline |
| `DET-ML-001` | ML Behavioral Anomaly | Defense Evasion (`TA0005`) | `T1027` Obfuscated Payloads | HIGH | `IsolationForest` + Entropy |
