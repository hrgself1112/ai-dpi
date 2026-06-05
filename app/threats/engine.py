import json
from collections import Counter, defaultdict
from typing import Any, Dict, Iterable, List, Optional

from app.capture.packet_parser import is_private_ip
from app.config import settings
from app.database import execute, fetch_all
from app.explanations.explanation_service import explain_threat
from app.threats.ioc import find_indicator, load_indicators
from app.threats.mitre import mitre_for
from app.threats.rules import rule_by_name


def detect_threats() -> int:
    flows = fetch_all("SELECT * FROM flows")
    packets = fetch_all("SELECT * FROM packets")
    indicators = load_indicators()
    inserted = 0
    inserted += detect_ioc_matches(flows, packets, indicators)
    inserted += detect_large_transfers(flows)
    inserted += detect_port_scans(flows)
    inserted += detect_connection_bursts(flows)
    inserted += detect_excessive_dns(packets)
    inserted += detect_unusual_protocol_usage(flows)
    return inserted


def detect_ioc_matches(flows: Iterable[Dict[str, Any]], packets: Iterable[Dict[str, Any]], indicators: List[Dict]) -> int:
    inserted = 0
    for flow in flows:
        for field in ("source_ip", "destination_ip"):
            indicator = find_indicator(flow.get(field), "ip", indicators)
            if indicator:
                evidence = f"{field} {flow.get(field)} matched {indicator['source']} confidence {indicator['confidence']}%."
                inserted += insert_threat(
                    flow_id=flow["id"],
                    threat_type=indicator["threat_type"],
                    severity="Critical" if int(indicator["confidence"]) >= 90 else "High",
                    rule_name="ioc_ip_match",
                    evidence=evidence,
                    fingerprint=f"ioc:ip:{flow['id']}:{field}:{flow.get(field)}",
                )

    for packet in packets:
        domain = packet.get("dns_query")
        indicator = find_indicator(domain, "domain", indicators)
        if indicator:
            evidence = f"DNS query {domain} matched {indicator['source']} confidence {indicator['confidence']}%."
            inserted += insert_threat(
                flow_id=None,
                threat_type=indicator["threat_type"],
                severity="Critical" if int(indicator["confidence"]) >= 90 else "High",
                rule_name="ioc_domain_match",
                evidence=evidence,
                fingerprint=f"ioc:domain:{packet['id']}:{domain}",
            )
    return inserted


def detect_large_transfers(flows: Iterable[Dict[str, Any]]) -> int:
    rule = rule_by_name("large_outbound_transfer")
    inserted = 0
    for flow in flows:
        if (
            is_private_ip(flow.get("source_ip"))
            and not is_private_ip(flow.get("destination_ip"))
            and int(flow.get("total_bytes") or 0) >= settings.large_transfer_bytes
        ):
            evidence = (
                f"{flow['source_ip']} sent {int(flow['total_bytes']):,} bytes to "
                f"{flow['destination_ip']} over {float(flow['duration']):.2f}s."
            )
            inserted += insert_threat(
                flow_id=flow["id"],
                threat_type=rule.threat_type,
                severity=rule.severity,
                rule_name=rule.name,
                evidence=evidence,
                fingerprint=f"large-transfer:{flow['id']}",
            )
    return inserted


def detect_port_scans(flows: Iterable[Dict[str, Any]]) -> int:
    rule = rule_by_name("port_scan_behavior")
    by_source: Dict[str, set] = defaultdict(set)
    sample_flow: Dict[str, Dict[str, Any]] = {}
    for flow in flows:
        source = flow.get("source_ip")
        if not source:
            continue
        by_source[source].add(int(flow.get("destination_port") or 0))
        sample_flow[source] = flow

    inserted = 0
    for source, ports in by_source.items():
        if len(ports) >= settings.port_scan_unique_ports:
            flow = sample_flow[source]
            evidence = f"{source} contacted {len(ports)} unique destination ports."
            inserted += insert_threat(
                flow_id=flow["id"],
                threat_type=rule.threat_type,
                severity=rule.severity,
                rule_name=rule.name,
                evidence=evidence,
                fingerprint=f"port-scan:{source}:{len(ports)}",
            )
    return inserted


def detect_connection_bursts(flows: Iterable[Dict[str, Any]]) -> int:
    rule = rule_by_name("suspicious_connection_burst")
    counts = Counter(flow.get("source_ip") for flow in flows if flow.get("source_ip"))
    sample_flow = {flow.get("source_ip"): flow for flow in flows if flow.get("source_ip")}
    inserted = 0
    for source, count in counts.items():
        if count >= settings.connection_burst_threshold:
            evidence = f"{source} created {count} distinct flows."
            inserted += insert_threat(
                flow_id=sample_flow[source]["id"],
                threat_type=rule.threat_type,
                severity=rule.severity,
                rule_name=rule.name,
                evidence=evidence,
                fingerprint=f"connection-burst:{source}:{count}",
            )
    return inserted


def detect_excessive_dns(packets: Iterable[Dict[str, Any]]) -> int:
    rule = rule_by_name("excessive_dns_queries")
    dns_packets = [packet for packet in packets if packet.get("dns_query")]
    counts = Counter(packet.get("source_ip") for packet in dns_packets if packet.get("source_ip"))
    inserted = 0
    for source, count in counts.items():
        if count >= settings.excessive_dns_threshold:
            evidence = f"{source} issued {count} DNS queries."
            inserted += insert_threat(
                flow_id=None,
                threat_type=rule.threat_type,
                severity=rule.severity,
                rule_name=rule.name,
                evidence=evidence,
                fingerprint=f"dns-burst:{source}:{count}",
            )
    return inserted


def detect_unusual_protocol_usage(flows: Iterable[Dict[str, Any]]) -> int:
    rule = rule_by_name("unusual_protocol_usage")
    inserted = 0
    for flow in flows:
        protocol = str(flow.get("protocol") or "").upper()
        destination_port = int(flow.get("destination_port") or 0)
        unusual = (protocol == "UDP" and destination_port in (22, 25, 80, 443)) or (
            protocol == "TCP" and destination_port == 53
        )
        if unusual:
            evidence = f"{protocol} traffic observed on destination port {destination_port}."
            inserted += insert_threat(
                flow_id=flow["id"],
                threat_type=rule.threat_type,
                severity=rule.severity,
                rule_name=rule.name,
                evidence=evidence,
                fingerprint=f"unusual-protocol:{flow['id']}",
            )
    return inserted


def insert_threat(
    flow_id: Optional[int],
    threat_type: str,
    severity: str,
    rule_name: str,
    evidence: str,
    fingerprint: str,
) -> int:
    technique, name = mitre_for(threat_type)
    explanation = explain_threat(threat_type, severity, evidence, technique, name)
    before = len(fetch_all("SELECT id FROM threats WHERE fingerprint = ?", (fingerprint,)))
    execute(
        """
        INSERT OR IGNORE INTO threats (
            flow_id, threat_type, severity, rule_name, mitre_technique,
            mitre_name, evidence, explanation, fingerprint
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (flow_id, threat_type, severity, rule_name, technique, name, evidence, explanation, fingerprint),
    )
    after = len(fetch_all("SELECT id FROM threats WHERE fingerprint = ?", (fingerprint,)))
    return 1 if after > before else 0


def rules_summary() -> List[Dict[str, str]]:
    from app.threats.rules import RULES

    rows = []
    for rule in RULES:
        technique, name = mitre_for(rule.threat_type)
        rows.append(
            {
                "name": rule.name,
                "threat_type": rule.threat_type,
                "severity": rule.severity,
                "description": rule.description,
                "mitre_technique": technique,
                "mitre_name": name,
            }
        )
    return rows

