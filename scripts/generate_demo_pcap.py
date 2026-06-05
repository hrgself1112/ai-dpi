import argparse
import sys
from datetime import datetime
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app.config import SAMPLE_DIR
from app.services.demo_data import build_demo_packets


def tcp_flags(value: str) -> str:
    flags = set((value or "").split(","))
    output = ""
    if "FIN" in flags:
        output += "F"
    if "SYN" in flags:
        output += "S"
    if "RST" in flags:
        output += "R"
    if "PSH" in flags:
        output += "P"
    if "ACK" in flags:
        output += "A"
    if "URG" in flags:
        output += "U"
    return output or "A"


def packet_payload(packet_length: int, overhead: int) -> bytes:
    size = max(min(int(packet_length) - overhead, 1200), 0)
    return b"A" * size


def build_scapy_packets() -> list:
    try:
        from scapy.all import DNS, DNSQR, Ether, IP, Raw, TCP, UDP
    except ImportError as exc:
        raise RuntimeError("Scapy is required to generate the demo PCAP.") from exc

    scapy_packets = []
    for row in build_demo_packets():
        ethernet = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        ip = IP(src=row["source_ip"], dst=row["destination_ip"], ttl=int(row.get("ttl") or 64))
        if row["protocol"] == "TCP":
            transport = TCP(
                sport=int(row["source_port"]),
                dport=int(row["destination_port"]),
                flags=tcp_flags(row.get("tcp_flags") or "ACK"),
            )
            payload = Raw(packet_payload(row["packet_length"], 54))
            packet = ethernet / ip / transport / payload
        elif row["protocol"] == "UDP":
            transport = UDP(sport=int(row["source_port"]), dport=int(row["destination_port"]))
            if row.get("dns_query") and int(row["destination_port"]) == 53:
                packet = ethernet / ip / transport / DNS(rd=1, qd=DNSQR(qname=row["dns_query"]))
            else:
                packet = ethernet / ip / transport / Raw(packet_payload(row["packet_length"], 42))
        else:
            continue
        packet.time = datetime.fromisoformat(row["timestamp"]).timestamp()
        scapy_packets.append(packet)
    return scapy_packets


def generate_demo_pcap(output: Path) -> Path:
    try:
        from scapy.all import wrpcap
    except ImportError as exc:
        raise RuntimeError("Scapy is required to generate the demo PCAP.") from exc

    output.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(output), build_scapy_packets())
    return output


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate a synthetic DPI demo PCAP.")
    parser.add_argument("--output", default=str(SAMPLE_DIR / "demo_traffic.pcap"))
    args = parser.parse_args()
    path = generate_demo_pcap(Path(args.output))
    print(f"Wrote {path}")


if __name__ == "__main__":
    main()
