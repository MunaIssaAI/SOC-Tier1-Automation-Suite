import json
from datetime import datetime, timezone

def build_servicenow_escalation(incident_json):
    data = json.loads(incident_json)
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    report = f"""
============================================================
SERVICENOW ESCALATION TICKET - SITA CYBER DEFENSE SOC
============================================================
Generated (UTC) : {now_utc}
Ticket Priority : {data['priority']}
MITRE Mapping   : {data['mitre_tactic']} ({data['mitre_technique']})
Affected Asset  : {data['asset_name']} | IP: {data['asset_ip']}
User Account    : {data['user']}

1. INVESTIGATION SUMMARY:
{data['summary']}

2. VALIDATED INDICATORS OF COMPROMISE (IoCs):
- Malicious IP  : {data['ioc_ip']}
- File SHA-256  : {data['ioc_hash']}

3. CONTAINMENT ACTIONS EXECUTED (TIER 1):
{data['containment']}

4. RECOMMENDED NEXT STEPS (TIER 2):
{data['next_steps']}
============================================================
"""
    return report

if __name__ == "__main__":
    sample_data = json.dumps({
        "priority": "P2 - High",
        "mitre_tactic": "Execution & C2",
        "mitre_technique": "T1059.001 / T1071",
        "asset_name": "AMM-OPS-WS14",
        "asset_ip": "10.20.30.14",
        "user": "sara.k",
        "summary": "Confirmed True Positive: Office macro spawned encoded PowerShell reaching known C2.",
        "ioc_ip": "45.33.22.11",
        "ioc_hash": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        "containment": "- Host isolated via CrowdStrike Falcon.\n- C2 IP blocked at firewall.",
        "next_steps": "- Conduct memory dump analysis and re-image endpoint."
    })
    print(build_servicenow_escalation(sample_data))
