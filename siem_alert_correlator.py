from collections import defaultdict

def correlate_siem_events(events):
    failed_logins = defaultdict(int)
    compromised_hosts = set()
    alerts = []

    for event in events:
        src_ip = event.get("src_ip")
        host = event.get("host")
        event_id = event.get("event_id")

        if event_id == 4625:
            failed_logins[(src_ip, host)] += 1
        elif event_id == 4624 and failed_logins[(src_ip, host)] >= 3:
            compromised_hosts.add(host)
            alerts.append(f"[CRITICAL] Brute-Force Success on {host} from {src_ip} -> MITRE T1110")
        elif event_id == 3 and host in compromised_hosts:
            dest_ip = event.get("dest_ip")
            alerts.append(f"[HIGH] Post-Compromise C2 Outbound Connection from {host} to {dest_ip} -> MITRE T1071")

    return alerts

if __name__ == "__main__":
    sample_telemetry = [
        {"event_id": 4625, "src_ip": "185.220.101.4", "host": "AMM-GATE-01"},
        {"event_id": 4625, "src_ip": "185.220.101.4", "host": "AMM-GATE-01"},
        {"event_id": 4625, "src_ip": "185.220.101.4", "host": "AMM-GATE-01"},
        {"event_id": 4624, "src_ip": "185.220.101.4", "host": "AMM-GATE-01"},
        {"event_id": 3, "src_ip": "10.10.20.5", "dest_ip": "45.33.22.11", "host": "AMM-GATE-01"}
    ]
    for alert in correlate_siem_events(sample_telemetry):
        print(alert)
