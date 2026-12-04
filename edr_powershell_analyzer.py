import base64
import re

def analyze_edr_process(parent_proc, child_proc, cmd_line):
    suspicious_parents = {"winword.exe", "excel.exe", "outlook.exe", "powerpnt.exe"}
    suspicious_children = {"powershell.exe", "cmd.exe", "mshta.exe", "wscript.exe"}

    if parent_proc.lower() in suspicious_parents and child_proc.lower() in suspicious_children:
        print(f"[CRITICAL] Malicious Office Macro Behavior: {parent_proc} spawned {child_proc} -> MITRE T1204.002")

    enc_match = re.search(r"-(?:e|enc|encodedcommand)\s+([A-Za-z0-9+/=]+)", cmd_line, re.IGNORECASE)
    if enc_match:
        try:
            raw_bytes = base64.b64decode(enc_match.group(1))
            decoded = raw_bytes.decode("utf-16le", errors="ignore").strip("\x00")
            print(f"[ALERT] Obfuscated Command Decoded -> {decoded} -> MITRE T1059.001")
        except Exception as err:
            print(f"[ERROR] Failed to decode Base64 payload: {err}")

if __name__ == "__main__":
    cmd = "powershell.exe -NoP -W Hidden -Enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA"
    analyze_edr_process("WINWORD.EXE", "powershell.exe", cmd)
