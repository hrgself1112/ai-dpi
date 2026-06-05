from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

from app.database import init_db, insert_packets, reset_demo_data
from app.services.pipeline import run_detection_pipeline


def load_demo_data(reset: bool = True) -> dict:
    init_db()
    if reset:
        reset_demo_data(include_models=False)

    packets = build_demo_packets()
    stored = insert_packets(packets)
    result = run_detection_pipeline()
    result.update(
        {
            "packets_loaded": stored,
            "reset": reset,
            "scenario": "normal web, DNS IOC, C2 match, port scan, SSH SYN burst, and data exfiltration",
        }
    )
    return result


def build_demo_packets() -> List[Dict]:
    base = datetime.now(timezone.utc) - timedelta(minutes=18)
    packets: List[Dict] = []

    add_tcp_flow(packets, base, 0, "10.10.1.10", "93.184.216.34", 51010, 80, 18, 700, 0.32)
    add_tcp_flow(packets, base, 8, "10.10.1.11", "142.250.72.206", 51011, 443, 36, 1300, 0.24)
    add_udp_flow(packets, base, 18, "10.10.1.15", "9.9.9.9", 53010, 53, 8, 86, 0.18, "api.service.example")
    add_udp_flow(packets, base, 28, "10.10.1.24", "198.51.100.44", 61000, 1194, 62, 920, 0.26)
    add_udp_flow(packets, base, 44, "10.10.1.25", "203.0.113.80", 62000, 3074, 80, 1180, 0.17)

    # IOC and DNS threat-intel scenario.
    add_tcp_flow(packets, base, 62, "10.10.1.33", "203.0.113.66", 51444, 443, 16, 1100, 0.20)
    for index in range(32):
        add_packet(
            packets,
            base + timedelta(seconds=76 + index * 0.11),
            "10.10.1.30",
            "1.1.1.1",
            53000 + index,
            53,
            "UDP",
            92,
            dns_query="c2-demo.example" if index % 4 == 0 else f"host{index}.example",
        )

    # Port scan: one host touches many destination ports.
    scan_ports = [
        21,
        22,
        23,
        25,
        53,
        80,
        110,
        135,
        139,
        143,
        389,
        443,
        445,
        465,
        587,
        993,
        995,
        1433,
        1521,
        3306,
        3389,
        5432,
        5900,
        6379,
        8080,
    ]
    for index, port in enumerate(scan_ports):
        add_packet(
            packets,
            base + timedelta(seconds=95 + index * 0.08),
            "10.10.1.50",
            "198.51.100.10",
            40000 + index,
            port,
            "TCP",
            64,
            tcp_flags="SYN",
        )

    # Fast SYN-heavy SSH flow for anomaly scoring.
    for index in range(35):
        add_packet(
            packets,
            base + timedelta(seconds=104 + index * 0.002),
            "10.10.1.60",
            "198.51.100.20",
            53322,
            22,
            "TCP",
            74,
            tcp_flags="SYN",
        )

    # Large outbound transfer to a public host.
    add_tcp_flow(packets, base, 122, "10.10.1.70", "45.33.32.156", 54444, 443, 42, 800_000, 0.18)

    # Unusual protocol rule: TCP to DNS port.
    add_tcp_flow(packets, base, 146, "10.10.1.80", "8.8.8.8", 55555, 53, 10, 300, 0.25)

    packets.sort(key=lambda packet: packet["timestamp"])
    return packets


def add_tcp_flow(
    packets: List[Dict],
    base: datetime,
    offset_seconds: float,
    source_ip: str,
    destination_ip: str,
    source_port: int,
    destination_port: int,
    count: int,
    packet_length: int,
    interval_seconds: float,
) -> None:
    for index in range(count):
        flags = "ACK"
        if index == 0:
            flags = "SYN"
        elif index == count - 1:
            flags = "FIN,ACK"
        add_packet(
            packets,
            base + timedelta(seconds=offset_seconds + index * interval_seconds),
            source_ip,
            destination_ip,
            source_port,
            destination_port,
            "TCP",
            packet_length,
            tcp_flags=flags,
        )


def add_udp_flow(
    packets: List[Dict],
    base: datetime,
    offset_seconds: float,
    source_ip: str,
    destination_ip: str,
    source_port: int,
    destination_port: int,
    count: int,
    packet_length: int,
    interval_seconds: float,
    dns_query: Optional[str] = None,
) -> None:
    for index in range(count):
        add_packet(
            packets,
            base + timedelta(seconds=offset_seconds + index * interval_seconds),
            source_ip,
            destination_ip,
            source_port,
            destination_port,
            "UDP",
            packet_length,
            dns_query=dns_query if destination_port == 53 else None,
        )


def add_packet(
    packets: List[Dict],
    timestamp: datetime,
    source_ip: str,
    destination_ip: str,
    source_port: int,
    destination_port: int,
    protocol: str,
    packet_length: int,
    tcp_flags: Optional[str] = None,
    dns_query: Optional[str] = None,
) -> None:
    packets.append(
        {
            "timestamp": timestamp.isoformat(),
            "interface": "demo",
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "source_port": source_port,
            "destination_port": destination_port,
            "protocol": protocol,
            "packet_length": packet_length,
            "tcp_flags": tcp_flags,
            "ttl": 64,
            "dns_query": dns_query,
            "raw_summary": f"{protocol} {source_ip}:{source_port} -> {destination_ip}:{destination_port}",
        }
    )

