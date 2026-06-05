MITRE_ATTACK = {
    "Port Scan": ("T1046", "Network Service Discovery"),
    "Large Outbound Transfer": ("T1041", "Exfiltration Over C2 Channel"),
    "Brute Force": ("T1110", "Brute Force"),
    "Suspicious Connection Burst": ("T1071", "Application Layer Protocol"),
    "Excessive DNS Queries": ("T1071.004", "DNS"),
    "Known C2 Server": ("T1071", "Application Layer Protocol"),
    "Known C2 Domain": ("T1071.004", "DNS"),
    "Malicious IP": ("T1105", "Ingress Tool Transfer"),
    "Malicious Domain": ("T1071.004", "DNS"),
    "Unusual Protocol Usage": ("T1205", "Traffic Signaling"),
}


def mitre_for(threat_type: str) -> tuple:
    return MITRE_ATTACK.get(threat_type, ("", ""))

