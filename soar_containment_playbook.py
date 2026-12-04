from datetime import datetime, timezone

CRITICAL_AIRPORT_SERVERS = {"SRV-BAGGAGE-01", "SRV-FLIGHT-DB", "DC-AMMAN-01"}

def execute_containment_playbook(hostname, severity, ioc_ip):
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    print(f"[{ts}] Executing Containment Playbook for {hostname} (Severity: {severity})")

    if hostname in CRITICAL_AIRPORT_SERVERS:
        print(f"[HOLD] {hostname} is a Mission-Critical Server! Automatic isolation paused to prevent downtime.")
        print("[ACTION] Escalating immediately to Tier 2 & SOC Manager for controlled containment.")
        return

    if severity in {"HIGH", "CRITICAL"}:
        print(f"[SUCCESS] EDR API Call: Host {hostname} isolated from corporate network.")
        print(f"[SUCCESS] Firewall API Call: Outbound traffic to {ioc_ip} blocked.")
    else:
        print(f"[INFO] Severity is {severity}. Monitoring host and gathering additional telemetry.")

if __name__ == "__main__":
    execute_containment_playbook("WS-AMM-DESK09", "HIGH", "45.33.22.11")
    execute_containment_playbook("SRV-FLIGHT-DB", "CRITICAL", "45.33.22.11")
