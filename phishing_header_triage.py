import re
from urllib.parse import urlparse

def triage_phishing_email(header_text, body_urls):
    from_match = re.search(r"From:.*<(.+?)>", header_text)
    ret_match = re.search(r"Return-Path:.*<(.+?)>", header_text)

    from_domain = from_match.group(1).split("@")[-1].lower() if from_match else ""
    ret_domain = ret_match.group(1).split("@")[-1].lower() if ret_match else ""

    if from_domain and ret_domain and from_domain != ret_domain:
        print(f"[HIGH] Email Spoofing Detected: Visible ({from_domain}) != Actual ({ret_domain}) -> MITRE T1566")

    for check in ["spf=fail", "dkim=fail", "dmarc=fail"]:
        if check in header_text.lower():
            print(f"[ALERT] Email Authentication Failure: {check.upper()}")

    suspicious_tlds = {".xyz", ".top", ".tk", ".zip", ".click"}
    for url in body_urls:
        domain = urlparse(url).netloc.lower()
        if any(domain.endswith(tld) for tld in suspicious_tlds):
            print(f"[WARNING] High-Risk URL TLD Detected in Body: {url}")

if __name__ == "__main__":
    sample_header = "From: SITA IT <it@sita.aero>\nReturn-Path: <support@sita-login-verify.xyz>\nAuthentication-Results: spf=fail; dkim=none; dmarc=fail"
    triage_phishing_email(sample_header, ["http://sita-login-verify.xyz"])
