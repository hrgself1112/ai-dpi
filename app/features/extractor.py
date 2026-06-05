import math
from statistics import mean, pstdev
from typing import Any, Dict, Iterable, List, Sequence

from app.database import fetch_all, fetch_one
from app.flows.flow_engine import get_packets_for_flow, parse_time


FEATURE_COLUMNS = [
    "packet_count",
    "byte_count",
    "flow_duration",
    "avg_packet_size",
    "tcp_syn_count",
    "tcp_ack_count",
    "tcp_fin_count",
    "tcp_rst_count",
    "packet_rate",
    "bytes_per_second",
    "protocol_tcp",
    "protocol_udp",
    "protocol_icmp",
    "destination_port",
    "interarrival_mean",
    "interarrival_std",
]


PROTOCOLS = ("TCP", "UDP", "ICMP")


def extract_features_for_flow_id(flow_id: int) -> Dict[str, float]:
    flow = fetch_one("SELECT * FROM flows WHERE id = ?", (flow_id,))
    if not flow:
        raise ValueError(f"Flow id {flow_id} does not exist.")
    return extract_features(flow)


def extract_features(flow: Dict[str, Any], packets: Sequence[Dict[str, Any]] = ()) -> Dict[str, float]:
    packet_rows = list(packets) if packets else get_packets_for_flow(flow)
    flag_counts = count_tcp_flags(packet_rows)
    interarrival_mean, interarrival_std = interarrival_stats(packet_rows)
    protocol = str(flow.get("protocol") or "OTHER").upper()

    features = {
        "packet_count": float(flow.get("total_packets") or 0),
        "byte_count": float(flow.get("total_bytes") or 0),
        "flow_duration": float(flow.get("duration") or 0),
        "avg_packet_size": float(flow.get("avg_packet_size") or 0),
        "tcp_syn_count": float(flag_counts.get("SYN", 0)),
        "tcp_ack_count": float(flag_counts.get("ACK", 0)),
        "tcp_fin_count": float(flag_counts.get("FIN", 0)),
        "tcp_rst_count": float(flag_counts.get("RST", 0)),
        "packet_rate": float(flow.get("packets_per_second") or 0),
        "bytes_per_second": float(flow.get("bytes_per_second") or 0),
        "protocol_tcp": 1.0 if protocol == "TCP" else 0.0,
        "protocol_udp": 1.0 if protocol == "UDP" else 0.0,
        "protocol_icmp": 1.0 if protocol == "ICMP" else 0.0,
        "destination_port": float(flow.get("destination_port") or 0),
        "interarrival_mean": interarrival_mean,
        "interarrival_std": interarrival_std,
    }
    return {column: sanitize_number(features[column]) for column in FEATURE_COLUMNS}


def feature_vector(features: Dict[str, float]) -> List[float]:
    return [float(features.get(column, 0.0)) for column in FEATURE_COLUMNS]


def matrix_from_feature_rows(rows: Iterable[Dict[str, Any]]) -> List[List[float]]:
    matrix = []
    for row in rows:
        matrix.append([float(row.get(column, 0.0) or 0.0) for column in FEATURE_COLUMNS])
    return matrix


def extract_all_flow_features(limit: int = 5000) -> List[Dict[str, float]]:
    flows = fetch_all("SELECT * FROM flows ORDER BY start_time DESC LIMIT ?", (limit,))
    return [extract_features(flow) for flow in flows]


def count_tcp_flags(packets: Sequence[Dict[str, Any]]) -> Dict[str, int]:
    counts = {"SYN": 0, "ACK": 0, "FIN": 0, "RST": 0}
    for packet in packets:
        raw_flags = str(packet.get("tcp_flags") or "")
        for flag in counts:
            if flag in raw_flags.split(","):
                counts[flag] += 1
    return counts


def interarrival_stats(packets: Sequence[Dict[str, Any]]) -> List[float]:
    if len(packets) < 2:
        return [0.0, 0.0]
    timestamps = [parse_time(packet["timestamp"]) for packet in packets]
    deltas = [
        max((timestamps[index] - timestamps[index - 1]).total_seconds(), 0.0)
        for index in range(1, len(timestamps))
    ]
    return [sanitize_number(mean(deltas)), sanitize_number(pstdev(deltas) if len(deltas) > 1 else 0.0)]


def sanitize_number(value: float) -> float:
    if math.isnan(value) or math.isinf(value):
        return 0.0
    return float(value)

