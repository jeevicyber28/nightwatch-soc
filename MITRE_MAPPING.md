# MITRE ATT&CK Mapping — Nightwatch SOC v2

| Rule ID | Detection Name | Tactic | Technique | Severity | Layer |
|---------|----------------|--------|-----------|----------|-------|
| `DET-AUTH-001` | Brute Force | Credential Access (`TA0006`) | `T1110` Brute Force | HIGH | Threshold Correlation |
| `DET-AUTH-002` | Account Compromise | Defense Evasion / Initial Access | `T1078` Valid Accounts | CRITICAL | Sequence Kill-Chain |
| `DET-WEB-001` | SQL Injection | Initial Access (`TA0001`) | `T1190` Exploit Public-Facing Application | HIGH | Stateless YAML + Regex |
| `DET-END-001` | Suspicious PowerShell | Execution (`TA0002`) | `T1059.001` PowerShell | HIGH | Stateless YAML + Collector |
| `DET-NET-001` | Port Scan | Discovery (`TA0007`) | `T1046` Network Service Scanning | MEDIUM | Distinct Port Window |
| `DET-IAM-001` | Privilege Escalation | Privilege Escalation (`TA0004`) | `T1068` Exploitation for Privilege Escalation | CRITICAL | Stateless YAML |
| `DET-INS-001` | Insider Exfiltration Risk | Exfiltration (`TA0010`) | `T1048` Exfiltration Over Alternative Protocol | HIGH | Stateless YAML |
| `DET-NET-002` | Suspicious IP / C2 | Command & Control (`TA0011`) | `T1071` Application Layer Protocol | HIGH | Threat Intel Correlation |
| `DET-ML-001` | ML Behavioral Anomaly | Defense Evasion (`TA0005`) | `T1027` Obfuscated Files or Information | HIGH | `IsolationForest` + Entropy |
