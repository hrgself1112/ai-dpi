import ipaddress
import socket
from datetime import datetime, timezone
from typing import Any, Dict, Optional


TCP_FLAG_BITS = [
    ("FIN", 0x01),
    ("SYN", 0x02),
    ("RST", 0x04),
    ("PSH", 0x08),
    ("ACK", 0x10),
    ("URG", 0x20),
    ("ECE", 0x40),
    ("CWR", 0x80),
]


def timestamp_from_epoch(value: float) -> str:
    return datetime.fromtimestamp(float(value), timezone.utc).isoformat()


def tcp_flags_to_text(flags: int) -> str:
    names = [name for name, bit in TCP_FLAG_BITS if flags & bit]
    return ",".join(names) if names else "NONE"


def protocol_from_number(proto: int) -> str:
    return {1: "ICMP", 6: "TCP", 17: "UDP"}.get(int(proto), f"IP-{proto}")


def safe_ip(raw: bytes) -> str:
    return socket.inet_ntoa(raw)


def is_private_ip(value: Optional[str]) -> bool:
    if not value:
        return False
    try:
        return ipaddress.ip_address(value).is_private
    except ValueError:
        return False


def parse_scapy_packet(packet: Any, interface: Optional[str] = None) -> Optional[Dict[str, Any]]:
    try:
        from scapy.layers.dns import DNS, DNSQR
        from scapy.layers.inet import ICMP, IP, TCP, UDP
    except ImportError as exc:
        raise RuntimeError("Scapy is required for live packet capture.") from exc

    if IP not in packet:
        return None


    ip_layer = packet[IP]
    protocol = protocol_from_number(ip_layer.proto)
    source_port = None
    destination_port = None
    tcp_flags = None
    dns_query = None

    if TCP in packet:
        tcp_layer = packet[TCP]
        source_port = int(tcp_layer.sport)
        destination_port = int(tcp_layer.dport)
        tcp_flags = tcp_flags_to_text(int(tcp_layer.flags))
        protocol = "TCP"
    elif UDP in packet:
        udp_layer = packet[UDP]
        source_port = int(udp_layer.sport)
        destination_port = int(udp_layer.dport)
        protocol = "UDP"
    elif ICMP in packet:
        protocol = "ICMP"

    if DNS in packet and packet[DNS].qd and DNSQR in packet:
        query = packet[DNSQR].qname
        dns_query = query.decode(errors="ignore").rstrip(".").lower() if isinstance(query, bytes) else str(query)

    return {
        "timestamp": timestamp_from_epoch(float(packet.time)),
        "interface": interface,
        "source_ip": str(ip_layer.src),
        "destination_ip": str(ip_layer.dst),
        "source_port": source_port,
        "destination_port": destination_port,
        "protocol": protocol,
        "packet_length": int(len(packet)),
        "tcp_flags": tcp_flags,
        "ttl": int(ip_layer.ttl),
        "dns_query": dns_query,
        "raw_summary": packet.summary(),
    }


def parse_dpkt_packet(timestamp: float, raw: bytes, interface: str = "pcap") -> Optional[Dict[str, Any]]:
    try:
        import dpkt
    except ImportError as exc:
        raise RuntimeError("dpkt is required for PCAP ingestion.") from exc

    try:
        ethernet = dpkt.ethernet.Ethernet(raw)
    except (dpkt.dpkt.NeedData, dpkt.dpkt.UnpackError):
        return None

    ip_packet = ethernet.data
    if not isinstance(ip_packet, dpkt.ip.IP):
        return None

    protocol = protocol_from_number(ip_packet.p)
    source_port = None
    destination_port = None
    tcp_flags = None
    dns_query = None

    if isinstance(ip_packet.data, dpkt.tcp.TCP):
        tcp = ip_packet.data
        source_port = int(tcp.sport)
        destination_port = int(tcp.dport)
        tcp_flags = tcp_flags_to_text(int(tcp.flags))
        protocol = "TCP"
    elif isinstance(ip_packet.data, dpkt.udp.UDP):
        udp = ip_packet.data
        source_port = int(udp.sport)
        destination_port = int(udp.dport)
        protocol = "UDP"
        if source_port == 53 or destination_port == 53:
            dns_query = _extract_dpkt_dns_query(dpkt, bytes(udp.data))
    elif isinstance(ip_packet.data, dpkt.icmp.ICMP):
        protocol = "ICMP"

    source_ip = safe_ip(ip_packet.src)
    destination_ip = safe_ip(ip_packet.dst)
    raw_summary = f"{protocol} {source_ip}:{source_port or '-'} -> {destination_ip}:{destination_port or '-'}"

    return {
        "timestamp": timestamp_from_epoch(timestamp),
        "interface": interface,
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "source_port": source_port,
        "destination_port": destination_port,
        "protocol": protocol,
        "packet_length": int(len(raw)),
        "tcp_flags": tcp_flags,
        "ttl": int(ip_packet.ttl),
        "dns_query": dns_query,
        "raw_summary": raw_summary,
    }


def _extract_dpkt_dns_query(dpkt_module: Any, payload: bytes) -> Optional[str]:
    try:
        dns = dpkt_module.dns.DNS(payload)
    except (dpkt_module.dpkt.NeedData, dpkt_module.dpkt.UnpackError):
        return None
    if not dns.qd:
        return None
    name = getattr(dns.qd[0], "name", None)
    return str(name).rstrip(".").lower() if name else None

