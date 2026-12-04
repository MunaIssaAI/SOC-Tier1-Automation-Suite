import hashlib
import os
import requests

def compute_sha256(filepath):
    if not os.path.isfile(filepath):
        return None
    sha256 = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            sha256.update(chunk)
    return sha256.hexdigest()

def query_abuseipdb(ip_address, api_key):
    url = "https://abuseipdb.com"
    headers = {"Accept": "application/json", "Key": api_key}
    params = {"ipAddress": ip_address, "maxAgeInDays": "90"}
    try:
        resp = requests.get(url, headers=headers, params=params, timeout=10)
        resp.raise_for_status()
        data = resp.json()["data"]
        return f"IP: {ip_address} | Score: {data['abuseConfidenceScore']}% | ISP: {data['isp']}"
    except requests.exceptions.RequestException as err:
        return f"API Request Failed: {err}"

if __name__ == "__main__":
    print("[INFO] Safe IoC Enricher Module Ready.")
