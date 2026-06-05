from typing import Dict, List, Optional

from app.capture.packet_parser import parse_scapy_packet
from app.config import settings
from app.database import insert_packets


def capture_live_packets(
    interface: Optional[str] = None,
    duration_seconds: Optional[int] = None,
    packet_limit: Optional[int] = None,
) -> Dict[str, object]:
    """Run a bounded live capture.

    This intentionally avoids a custom background worker in v1. The request blocks
    for a small demo-friendly capture window, then stores parsed packets.
    """

    try:
        from scapy.all import sniff
    except ImportError as exc:
        raise RuntimeError("Scapy is required for live packet capture.") from exc

    timeout = int(duration_seconds or settings.default_capture_seconds)
    limit = int(packet_limit or settings.default_packet_limit)
    raw_packets = sniff(iface=interface, timeout=timeout, count=limit, store=True)

    parsed_packets: List[Dict] = []
    for packet in raw_packets:
        parsed = parse_scapy_packet(packet, interface=interface or "default")
        if parsed:
            parsed_packets.append(parsed)

    stored = insert_packets(parsed_packets)
    return {
        "captured_packets": len(raw_packets),
        "stored_packets": stored,
        "interface": interface or "default",
        "duration_seconds": timeout,
    }

