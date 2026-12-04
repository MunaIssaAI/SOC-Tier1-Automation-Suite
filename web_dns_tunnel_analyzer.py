import re

def analyze_network_logs(web_logs, dns_queries):
    web_patterns = {
        "SQL Injection": r"(UNION\s+SELECT|OR\s+1=1|%27|--)",
        "Path Traversal": r"(\.\./\.\./|/etc/passwd|win\.ini)",
        "Automated Recon": r"(sqlmap|nikto|nmap|gobuster)"
    }

    for entry in web_logs:
        for attack, regex in web_patterns.items():
            if re.search(regex, entry, re.IGNORECASE):
                print(f"[HIGH] {attack} Detected in Web Log -> {entry.strip()}")

    for query in dns_queries:
        subdomain = query.split(".")[0]
        if len(subdomain) > 35:
            print(f"[CRITICAL] Possible DNS Tunneling / Exfiltration (Long Subdomain: {len(subdomain)} chars) -> {query} -> MITRE T1048.003")

if __name__ == "__main__":
    analyze_network_logs(
        ['185.220.101.4 - - "GET /api/flights?id=1 UNION SELECT password FROM users--" 200 1200 "-" "sqlmap"'],
        ["https://evil-c2.com"]
    )
