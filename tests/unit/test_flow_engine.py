from app.flows.flow_engine import build_flows_from_packets, make_flow_key


def test_build_flows_from_packets_calculates_rates():
    packets = [
        {
            "timestamp": "2026-06-01T00:00:00+00:00",
            "source_ip": "10.0.0.5",
            "destination_ip": "93.184.216.34",
            "source_port": 51500,
            "destination_port": 443,
            "protocol": "TCP",
            "packet_length": 100,
        },
        {
            "timestamp": "2026-06-01T00:00:04+00:00",
            "source_ip": "10.0.0.5",
            "destination_ip": "93.184.216.34",
            "source_port": 51500,
            "destination_port": 443,
            "protocol": "TCP",
            "packet_length": 300,
        },
    ]

    flows = build_flows_from_packets(packets)

    assert len(flows) == 1
    assert flows[0]["flow_key"] == make_flow_key(packets[0])
    assert flows[0]["total_packets"] == 2
    assert flows[0]["total_bytes"] == 400
    assert flows[0]["duration"] == 4.0
    assert flows[0]["avg_packet_size"] == 200
    assert flows[0]["packets_per_second"] == 0.5

