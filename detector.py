def detect_threat(process):
    cpu = process['cpu_percent']
    name = process['name']

    # Simple rules (you can improve later)
    if cpu > 50:
        return True, "High CPU usage"

    if name.lower() in ["unknown.exe", "malware.exe"]:
        return True, "Known malicious name"

    return False, "Safe"