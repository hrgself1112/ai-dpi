from app.threats.mitre import mitre_for


def test_mitre_mapping_for_port_scan_and_exfiltration():
    assert mitre_for("Port Scan") == ("T1046", "Network Service Discovery")
    assert mitre_for("Large Outbound Transfer") == ("T1041", "Exfiltration Over C2 Channel")

