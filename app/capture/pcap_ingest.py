from io import BytesIO
from typing import Dict, List

from app.capture.packet_parser import parse_dpkt_packet
from app.database import insert_packets


def parse_pcap_bytes(content: bytes, interface: str = "pcap-upload") -> List[Dict]:
    try:
        import dpkt
    except ImportError as exc:
        raise RuntimeError("dpkt is required for PCAP ingestion.") from exc

    reader = dpkt.pcap.Reader(BytesIO(content))
    packets = []
    for timestamp, raw in reader:
        parsed = parse_dpkt_packet(timestamp, raw, interface=interface)
        if parsed:
            packets.append(parsed)
    return packets


def ingest_pcap_bytes(content: bytes, interface: str = "pcap-upload") -> int:
    packets = parse_pcap_bytes(content, interface=interface)
    return insert_packets(packets)

