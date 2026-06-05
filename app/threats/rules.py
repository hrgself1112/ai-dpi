from dataclasses import dataclass


@dataclass(frozen=True)
class ThreatRule:
    name: str
    threat_type: str
    severity: str
    description: str


RULES = [
    ThreatRule(
        name="excessive_dns_queries",
        threat_type="Excessive DNS Queries",
        severity="Medium",
        description="Single host generated an unusually high number of DNS queries.",
    ),
    ThreatRule(
        name="large_outbound_transfer",
        threat_type="Large Outbound Transfer",
        severity="High",
        description="Private source host transferred a large byte volume to an external destination.",
    ),
    ThreatRule(
        name="port_scan_behavior",
        threat_type="Port Scan",
        severity="High",
        description="Single host contacted many destination ports in a short window.",
    ),
    ThreatRule(
        name="suspicious_connection_burst",
        threat_type="Suspicious Connection Burst",
        severity="Medium",
        description="Single host created an unusual number of flows.",
    ),
    ThreatRule(
        name="unusual_protocol_usage",
        threat_type="Unusual Protocol Usage",
        severity="Low",
        description="Protocol and destination port combination is uncommon.",
    ),
]


def rule_by_name(name: str) -> ThreatRule:
    for rule in RULES:
        if rule.name == name:
            return rule
    raise KeyError(name)

