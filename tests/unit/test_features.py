from app.features.extractor import FEATURE_COLUMNS, extract_features


def test_extract_features_counts_flags_and_interarrival():
    flow = {
        "total_packets": 3,
        "total_bytes": 300,
        "duration": 2.0,
        "avg_packet_size": 100,
        "packets_per_second": 1.5,
        "bytes_per_second": 150,
        "protocol": "TCP",
        "destination_port": 22,
    }
    packets = [
        {"timestamp": "2026-06-01T00:00:00+00:00", "tcp_flags": "SYN"},
        {"timestamp": "2026-06-01T00:00:01+00:00", "tcp_flags": "ACK"},
        {"timestamp": "2026-06-01T00:00:02+00:00", "tcp_flags": "FIN,ACK"},
    ]

    features = extract_features(flow, packets)

    assert list(features.keys()) == FEATURE_COLUMNS
    assert features["tcp_syn_count"] == 1
    assert features["tcp_ack_count"] == 2
    assert features["tcp_fin_count"] == 1
    assert features["protocol_tcp"] == 1
    assert features["interarrival_mean"] == 1

