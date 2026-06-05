from typing import Any, Dict


def explain_anomaly(flow: Dict[str, Any], anomaly_type: str, score: int, features: Dict[str, float]) -> Dict[str, str]:
    source = flow.get("source_ip")
    destination = flow.get("destination_ip")
    packets = int(features.get("packet_count", 0))
    bytes_seen = int(features.get("byte_count", 0))
    duration = float(features.get("flow_duration", 0.0))
    packet_rate = float(features.get("packet_rate", 0.0))

    what_happened = (
        f"Host {source} communicated with {destination} using {packets} packets "
        f"and {bytes_seen:,} bytes over {duration:.2f} seconds."
    )
    why_detected = (
        f"The flow was flagged as {anomaly_type} with anomaly score {score}/100. "
        f"Key drivers were packet rate {packet_rate:.2f}/s, total bytes {bytes_seen:,}, "
        f"and destination port {int(features.get('destination_port', 0))}."
    )
    risk = "High" if score >= 75 else "Medium"
    suggested_action = (
        "Validate the source host, inspect recent authentication and DNS activity, "
        "and capture a short PCAP slice for payload/context review."
    )
    return {
        "what_happened": what_happened,
        "why_detected": why_detected,
        "risk_level": risk,
        "suggested_action": suggested_action,
    }


def explain_threat(
    threat_type: str,
    severity: str,
    evidence: str,
    mitre_technique: str = "",
    mitre_name: str = "",
) -> str:
    mitre = f" It maps to {mitre_technique} ({mitre_name})." if mitre_technique else ""
    action = {
        "Critical": "Immediately isolate the host and preserve evidence.",
        "High": "Prioritize investigation and validate whether the activity is authorized.",
        "Medium": "Review host and network telemetry for related activity.",
        "Low": "Monitor for recurrence and tune the rule if expected.",
    }.get(severity, "Investigate the supporting evidence.")
    return f"{threat_type} was detected with {severity} severity. Evidence: {evidence}.{mitre} {action}"


def explain_prediction(label: str, confidence: float, probabilities: Dict[str, float], reason: str) -> str:
    ranked = sorted(probabilities.items(), key=lambda item: item[1], reverse=True)[:3]
    top = ", ".join(f"{name}={value * 100:.1f}%" for name, value in ranked) if ranked else f"{label}={confidence * 100:.1f}%"
    return f"Model predicted {label} with {confidence * 100:.1f}% confidence. Top probabilities: {top}. {reason}"

