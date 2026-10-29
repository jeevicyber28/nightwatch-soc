# 🛡️ Nightwatch SOC

### Mini SIEM & Incident Response Platform

[![Live Demo](https://img.shields.io/badge/Live%20Demo-Online-00FF66?style=for-the-badge&logo=githubpages&logoColor=black)](https://jeevicyber28.github.io/nightwatch-soc/)
[![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-3.x-000000?style=for-the-badge&logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-F5A623?style=for-the-badge)](LICENSE)

> 🌐 **Interactive Live Demo:** [https://jeevicyber28.github.io/nightwatch-soc/](https://jeevicyber28.github.io/nightwatch-soc/)  
> *(100% Free Forever · No installation or server required to explore the SOC Command Center)*

---

## 🌐 Live Interactive Demo

Experience Nightwatch SOC directly in your browser without any setup:

👉 **[Launch Nightwatch SOC Dashboard](https://jeevicyber28.github.io/nightwatch-soc/)**

Features available in the live interactive demo:
* 📊 **SOC Command Center:** Real-time event counts, alert severity mix, and attack metrics
* 🚨 **Alert Management:** Triage alerts with status updates (New, Investigating, Resolved, False Positive)
* 🧪 **Telemetry Simulation:** Trigger safe attack scenarios (Brute Force, SQLi, PowerShell cradle) in one click
* 🔍 **Security Event Explorer:** Search and filter normalized event logs across IPs, users, and hosts
* 🗺️ **MITRE ATT&CK Matrix:** Map live detections to ATT&CK technique IDs
* 🎯 **Threat Intelligence:** Cross-reference indicators with known suspicious IPs and malicious domains

---

## 🔍 Project Overview

Security teams deal with a large number of events every day. A SIEM helps collect and analyze these events to identify suspicious activity.

Nightwatch SOC simulates this process using security logs and detection rules. It provides a dashboard where security events and alerts can be monitored and investigated.

### Main workflow

```text
Security Logs
      ↓
Log Ingestion
      ↓
Normalization
      ↓
Detection Engine
      ↓
Correlation
      ↓
Security Alert
      ↓
Investigation
      ↓
Incident Response
```

---

## ✨ Features

* 📊 SOC monitoring dashboard
* 🔎 Security event monitoring and search
* 🚨 Alert generation and management
* 🛡️ Incident investigation workflow
* 🔐 Brute-force detection
* 👤 Account compromise detection
* 💻 Suspicious PowerShell detection
* 🌐 SQL injection detection
* 🚨 Suspicious IP activity detection
* 🔑 Privilege escalation detection
* 🧩 MITRE ATT&CK technique mapping
* 🌍 Local threat-intelligence lookup
* 🧪 Safe attack/telemetry simulations
* 💾 SQLite database persistence
* 🔌 Flask REST API
* 📱 Responsive dashboard

---

## 🧠 Detection Examples

### Brute Force

Multiple failed login attempts from the same source can trigger a brute-force alert.

```text
Failed Login
Failed Login
Failed Login
Failed Login
Failed Login
      ↓
🚨 Brute Force Alert
```

### Account Compromise

A series of failed logins followed by a successful login can indicate a possible account compromise.

```text
Failed Login × 5
       ↓
Successful Login
       ↓
🚨 Possible Account Compromise
```

---

## 🧪 Safe Attack Simulation

The project includes simulated security activity for testing the detection system.

Supported simulations:

```text
brute_force
web_attack
powershell
```

These simulations generate synthetic security telemetry locally. They are intended for testing and learning and do not perform attacks against real systems.

---

## 🖥️ Dashboard

The dashboard provides an overview of:

* Total events
* Active alerts
* Alert severity
* Open incidents
* Affected hosts
* Recent security activity

It also provides sections for:

**Alerts · Events · Incidents · Detection Rules · Threat Intelligence · MITRE ATT&CK**

---

## 🛠️ Technology Stack

| Component          | Technology            |
| ------------------ | --------------------- |
| Frontend           | HTML, CSS, JavaScript |
| Charts             | Chart.js              |
| Backend            | Python, Flask         |
| Database           | SQLite                |
| Detection          | Python + YAML rules   |
| Security Framework | MITRE ATT&CK          |

---

## 📂 Project Structure

```text
nightwatch-soc/
│
├── index.html                  # Live interactive demo (GitHub Pages)
├── app.py                      # Flask REST API backend
├── requirements.txt            # Python dependencies
│
├── dashboard/
│   └── index.html              # SOC dashboard template
│
├── engine/
│   ├── ingest.py               # Log ingestion pipeline
│   ├── parser.py               # Raw log parser (auth & web)
│   ├── normalize.py            # Event normalization
│   ├── detector.py             # Detection rule engine
│   └── correlator.py           # Threshold & sequence correlation
│
├── detections/
│   ├── brute_force.yml         # Brute-force detection rule
│   └── sql_injection.yml       # SQL injection detection rule
│
├── red_team/
│   ├── brute_force.py          # SSH brute force telemetry generator
│   ├── insider_threat.py       # Insider threat access simulation
│   └── web_attack.py           # Web attack / SQLi simulation
│
├── alerts/
│   └── alerts.json             # Alert output store
│
└── README.md
```

---

## 🚀 Getting Started

### 1. Clone the repository

```bash
git clone https://github.com/YOUR_USERNAME/nightwatch-soc.git
cd nightwatch-soc
```

### 2. Create a virtual environment

**Windows:**

```bash
python -m venv .venv
.venv\Scripts\activate
```

**Linux / macOS:**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Start the application

```bash
python app.py
```

### 5. Open the dashboard

```text
http://127.0.0.1:5000
```

---

## 🎯 MITRE ATT&CK Coverage

| Detection              | MITRE Technique |
| ---------------------- | --------------- |
| Brute Force            | T1110           |
| Account Compromise     | T1078           |
| SQL Injection          | T1190           |
| PowerShell             | T1059.001       |
| Privilege Escalation   | T1068           |
| Suspicious IP Activity | T1071           |

---

## 📚 What I Learned

This project helped me understand practical SOC concepts including:

* Security log analysis
* SIEM architecture
* Detection engineering
* Event normalization
* Alert generation
* Event correlation
* Incident investigation
* Incident response
* MITRE ATT&CK mapping
* Basic threat intelligence

---

## ⚠️ Disclaimer

This project is intended for educational purposes, portfolio demonstration, and local security testing.

All attack simulations are synthetic and designed to generate test telemetry only.

---

## 📌 Project Status

**Status: Active Development**

Future improvements may include:

* More detection rules
* Real-time event monitoring
* Advanced threat intelligence
* Improved correlation
* Automated response recommendations
* Additional SOC investigation features

---

## License & Attribution

This project was developed using an existing Mini SIEM repository as a starting point. The original repository did not contain a declared license or license file. Any redistribution of adapted source code should therefore be reviewed for applicable licensing and attribution requirements.
