# AEGIS — End-to-End SOC Home Lab

**Security Monitoring, Threat Detection & Incident Response**  
*Built with Splunk Enterprise 10.4.2 • Sysmon • Windows Event Logs • Kali Linux • MITRE ATT&CK • Discord • Python (Flask/SQLite)*

![Platform](https://img.shields.io/badge/Platform-Windows%2011%20%7C%20Kali%20Linux-blue)
![SIEM](https://img.shields.io/badge/SIEM-Splunk%20Enterprise%2010.4.2-green)
![Framework](https://img.shields.io/badge/Framework-MITRE%20ATT%26CK-red)
![Alerting](https://img.shields.io/badge/Alerting-Discord%20SOAR%20Alerts-5865F2)
![Console](https://img.shields.io/badge/Console-Python%20%7C%20Flask%20%7C%20SQLite-black)

---

## About This Project

**AEGIS** is my hands-on, end-to-end **SOC Home Lab** engineered to run smoothly on an **8 GB RAM** Windows 11 laptop. It simulates real-world security operations from start to finish: **attack simulation, log collection, threat detection, automated alerting, alert triage, and incident reporting**.

> **Core Focus:** Real SOC monitoring, log analysis, detection engineering, and alert response.  
> **Bonus Console:** A lightweight, enterprise-inspired **Python/Flask Operations Console** built on top of Splunk to practice Tier-1 triage, case tracking, and reporting.

---

## How the Lab Works (Architecture)
```mermaid
flowchart LR
    A[Kali Linux<br/>Attack Simulation] -->|Network / Auth Tests| B[Windows 11 Endpoint<br/>Sysmon + Defender + Event Logs]
    B -->|Universal Forwarder| C[Splunk Enterprise 10.4.2<br/>SIEM & SPL Rules]
    C -->|REST API Polling| D[Python Alert Engine<br/>12 MITRE ATT&CK Rules]
    D -->|Real-Time Alerts| E[Discord Channel<br/>SOAR Notifications]
    D -->|SQLite Deduplication| F[Flask SOC Console<br/>Triage, Hunting & Reports]
```
---

## 15-Step SOC Walkthrough (Planned Proof-of-Work)

1. Kali network scan
2. Sysmon telemetry capture
3. Splunk log ingestion
4. Detection rule match
5. Discord webhook alert
6. Flask console overview
7. Alerts queue review
8. Incident creation
9. MITRE ATT&CK mapping & Splunk detection evidence
10. Threat intel enrichment
11. Threat hunting query
12. Simulation run
13. Playbook execution
14. Closure notes & SOC overview dashboard
15. Health check & summary report
