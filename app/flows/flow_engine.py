from collections import defaultdict
from datetime import datetime
from typing import Any, Dict, Iterable, List, Tuple

from app.database import execute, fetch_all


def make_flow_key(packet: Dict[str, Any]) -> str:
    return "|".join(
        [
            str(packet.get("source_ip") or ""),
            str(packet.get("destination_ip") or ""),
            str(packet.get("source_port") or 0),
            str(packet.get("destination_port") or 0),
            str(packet.get("protocol") or "OTHER"),
        ]
    )


def parse_time(value: str) -> datetime:
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    return datetime.fromisoformat(value)


def reconstruct_flows() -> int:
    packets = fetch_all("SELECT * FROM packets ORDER BY timestamp ASC")
    flows = build_flows_from_packets(packets)
    for flow in flows:
        upsert_flow(flow)
    return len(flows)


def build_flows_from_packets(packets: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    grouped: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for packet in packets:
        if not packet.get("source_ip") or not packet.get("destination_ip"):
            continue
        grouped[make_flow_key(packet)].append(packet)

    flows = []
    for key, items in grouped.items():
        items.sort(key=lambda item: item["timestamp"])
        first = items[0]
        start = parse_time(items[0]["timestamp"])
        end = parse_time(items[-1]["timestamp"])
        duration = max((end - start).total_seconds(), 0.001)
        total_packets = len(items)
        total_bytes = sum(int(item.get("packet_length") or 0) for item in items)
        flows.append(
            {
                "flow_key": key,
                "source_ip": first.get("source_ip"),
                "destination_ip": first.get("destination_ip"),
                "source_port": first.get("source_port"),
                "destination_port": first.get("destination_port"),
                "protocol": first.get("protocol") or "OTHER",
                "start_time": items[0]["timestamp"],
                "end_time": items[-1]["timestamp"],
                "duration": duration,
                "total_packets": total_packets,
                "total_bytes": total_bytes,
                "avg_packet_size": total_bytes / total_packets if total_packets else 0.0,
                "packets_per_second": total_packets / duration,
                "bytes_per_second": total_bytes / duration,
            }
        )
    return flows


def upsert_flow(flow: Dict[str, Any]) -> int:
    return execute(
        """
        INSERT INTO flows (
            flow_key, source_ip, destination_ip, source_port, destination_port,
            protocol, start_time, end_time, duration, total_packets, total_bytes,
            avg_packet_size, packets_per_second, bytes_per_second
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(flow_key) DO UPDATE SET
            start_time = excluded.start_time,
            end_time = excluded.end_time,
            duration = excluded.duration,
            total_packets = excluded.total_packets,
            total_bytes = excluded.total_bytes,
            avg_packet_size = excluded.avg_packet_size,
            packets_per_second = excluded.packets_per_second,
            bytes_per_second = excluded.bytes_per_second,
            updated_at = CURRENT_TIMESTAMP
        """,
        (
            flow["flow_key"],
            flow.get("source_ip"),
            flow.get("destination_ip"),
            flow.get("source_port"),
            flow.get("destination_port"),
            flow.get("protocol", "OTHER"),
            flow["start_time"],
            flow["end_time"],
            flow["duration"],
            flow["total_packets"],
            flow["total_bytes"],
            flow["avg_packet_size"],
            flow["packets_per_second"],
            flow["bytes_per_second"],
        ),
    )


def get_packets_for_flow(flow: Dict[str, Any]) -> List[Dict[str, Any]]:
    return fetch_all(
        """
        SELECT * FROM packets
        WHERE source_ip = ?
          AND destination_ip = ?
          AND COALESCE(source_port, 0) = COALESCE(?, 0)
          AND COALESCE(destination_port, 0) = COALESCE(?, 0)
          AND protocol = ?
        ORDER BY timestamp ASC
        """,
        (
            flow.get("source_ip"),
            flow.get("destination_ip"),
            flow.get("source_port"),
            flow.get("destination_port"),
            flow.get("protocol"),
        ),
    )


def flow_tuple(flow: Dict[str, Any]) -> Tuple[str, str, int, int, str]:
    return (
        str(flow.get("source_ip") or ""),
        str(flow.get("destination_ip") or ""),
        int(flow.get("source_port") or 0),
        int(flow.get("destination_port") or 0),
        str(flow.get("protocol") or "OTHER"),
    )

