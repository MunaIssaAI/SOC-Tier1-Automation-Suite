# 🛡️ SOC Tier 1 Automation & Threat Triage Suite

![Python](https://shields.io)
![Focus](https://shields.io)
![Framework](https://shields.io)

## 📌 Overview
A collection of practical Python automation scripts designed to streamline daily **Security Operations Center (SOC Tier 1)** workflows. Built to accelerate alert triage, multi-source log correlation, identity threat detection, phishing analysis, and standardized incident documentation aligned with **MITRE ATT&CK** and enterprise ITSM platforms (**ServiceNow**).

---

## 🛠️ Included Tools & Modules

| # | Script / Module | Purpose & SOC Use Case | MITRE ATT&CK Mapping |
| :--- | :--- | :--- | :--- |
| **01** | `siem_alert_correlator.py` | Correlates Windows Security (`4625`, `4624`) and Sysmon (`Event ID 3`) logs to detect brute-force compromises followed by C2 outbound connections. | `T1110` (Brute Force)<br>`T1071` (App Layer Protocol) |
| **02** | `entra_id_threat_detector.py` | Monitors cloud identity sign-in logs to detect **Password Spraying** and **Impossible Travel** anomalies. | `T1110.003` (Password Spraying)<br>`T1078` (Valid Accounts) |
| **03** | `edr_powershell_analyzer.py` | Flags suspicious parent-child process trees (e.g., `winword.exe` -> `powershell.exe`) and decodes UTF-16LE Base64 obfuscated payloads. | `T1204.002` (Malicious File)<br>`T1059.001` (PowerShell) |
| **04** | `phishing_header_triage.py` | Automates email header inspection (`From` vs `Return-Path`), checks `SPF/DKIM/DMARC` failures, and flags high-risk URL TLDs. | `T1566` (Phishing) |
| **05** | `soar_containment_playbook.py` | Simulates automated EDR host isolation and firewall IP blocking while protecting mission-critical infrastructure from accidental downtime. | Incident Response (NIST Containment) |
| **06** | `safe_ioc_enricher.py` | Computes local `SHA-256` file hashes (preserving data confidentiality) and queries AbuseIPDB API for IP reputation enrichment. | Threat Intelligence Enrichment |
| **07** | `web_dns_tunnel_analyzer.py` | Parses web server logs for SQLi/Path Traversal patterns and inspects DNS queries for abnormally long subdomains indicating data exfiltration. | `T1190` (Exploit Public App)<br>`T1048.003` (DNS Exfiltration) |
| **08** | `servicenow_ticket_builder.py` | Converts raw JSON alert telemetry into structured, UTC-timestamped escalation reports ready for ServiceNow and shift handovers. | SOC Reporting & Escalation |

---

## 🚀 Key Operational Principles Demonstrated
* **Confidentiality First:** Local file hashing (`SHA-256`) prevents accidental leakage of sensitive corporate files to public sandboxes.
* **Business Continuity Awareness:** Containment playbooks include critical-asset safeguards to prevent operational disruption in high-availability environments.
* **Standardized Reporting:** All alerts are mapped to MITRE ATT&CK tactics and formatted in UTC for seamless Tier 2 escalation.

---

## 👤 Author
**Muna Khader Mohammad Issa**  
*Certified Cisco Junior Cybersecurity Analyst | Network Defense & Endpoint Security*  
🔗 [LinkedIn Profile](https://linkedin.com) | 💻 [GitHub Portfolio](https://github.com)
