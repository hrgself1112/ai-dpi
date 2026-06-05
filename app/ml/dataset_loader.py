import csv
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from app.config import DATASETS_DIR, SAMPLE_DIR, settings
from app.features.extractor import FEATURE_COLUMNS


PUBLIC_DATASETS = {
    "CICIDS2017": {
        "directory": DATASETS_DIR / "CICIDS2017",
        "purpose": "Flow-based intrusion and anomaly training.",
        "url": "https://www.unb.ca/cic/datasets/ids-2017.html",
    },
    "UNSW-NB15": {
        "directory": DATASETS_DIR / "UNSW-NB15",
        "purpose": "Modern attack and normal traffic baselines.",
        "url": "https://research.unsw.edu.au/projects/unsw-nb15-dataset",
    },
    "TON_IOT": {
        "directory": DATASETS_DIR / "TON_IOT",
        "purpose": "IoT and telemetry security scenarios.",
        "url": "https://research.unsw.edu.au/projects/toniot-datasets",
    },
}


PORT_LABELS = {
    20: "FTP",
    21: "FTP",
    22: "SSH",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "SMTP",
    143: "SMTP",
    443: "HTTPS",
    465: "SMTP",
    500: "VPN",
    554: "Streaming",
    587: "SMTP",
    993: "SMTP",
    1194: "VPN",
    1935: "Streaming",
    3074: "Gaming",
    4500: "VPN",
    5060: "VoIP",
    6881: "P2P",
    8080: "HTTP",
    27015: "Gaming",
}


def load_training_rows(dataset_path: Optional[str] = None) -> Tuple[List[Dict[str, float]], List[str]]:
    path = settings.resolve_dataset(dataset_path)
    if not path.exists():
        raise FileNotFoundError(f"Training dataset not found: {path}")

    features: List[Dict[str, float]] = []
    labels: List[str] = []
    with path.open(newline="") as handle:
        reader = csv.DictReader(handle)
        for raw_row in reader:
            row = normalize_training_row(raw_row)
            label = row.pop("traffic_label", None)
            if not label:
                label = infer_label_from_port(int(row.get("destination_port", 0)))
            features.append({column: float(row.get(column, 0.0) or 0.0) for column in FEATURE_COLUMNS})
            labels.append(str(label))
    return features, labels


def normalize_training_row(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Accept the local sample schema and common public flow-dataset column names."""

    normalized: Dict[str, Any] = {}
    aliases = {
        "packet_count": ["packet_count", "total_packets", "Total Fwd Packets", " Total Fwd Packets"],
        "byte_count": ["byte_count", "total_bytes", "Total Length of Fwd Packets", " Total Length of Fwd Packets"],
        "flow_duration": ["flow_duration", "duration", "Flow Duration", " Flow Duration"],
        "avg_packet_size": ["avg_packet_size", "Average Packet Size", " Avg Packet Size"],
        "packet_rate": ["packet_rate", "Flow Packets/s", " Flow Packets/s"],
        "bytes_per_second": ["bytes_per_second", "Flow Bytes/s", " Flow Bytes/s"],
        "destination_port": ["destination_port", "Destination Port", " Destination Port", "dst_port"],
        "interarrival_mean": ["interarrival_mean", "Flow IAT Mean", " Flow IAT Mean"],
        "interarrival_std": ["interarrival_std", "Flow IAT Std", " Flow IAT Std"],
        "traffic_label": ["traffic_label", "application", "app_label", "protocol_label"],
    }

    for target, names in aliases.items():
        normalized[target] = first_present(raw, names, default="")

    normalized["tcp_syn_count"] = first_present(raw, ["tcp_syn_count", "SYN Flag Count", " SYN Flag Count"], 0)
    normalized["tcp_ack_count"] = first_present(raw, ["tcp_ack_count", "ACK Flag Count", " ACK Flag Count"], 0)
    normalized["tcp_fin_count"] = first_present(raw, ["tcp_fin_count", "FIN Flag Count", " FIN Flag Count"], 0)
    normalized["tcp_rst_count"] = first_present(raw, ["tcp_rst_count", "RST Flag Count", " RST Flag Count"], 0)

    protocol = str(first_present(raw, ["protocol", "Protocol", " Protocol"], "")).upper()
    normalized["protocol_tcp"] = first_present(raw, ["protocol_tcp"], 1 if protocol in ("6", "TCP") else 0)
    normalized["protocol_udp"] = first_present(raw, ["protocol_udp"], 1 if protocol in ("17", "UDP") else 0)
    normalized["protocol_icmp"] = first_present(raw, ["protocol_icmp"], 1 if protocol in ("1", "ICMP") else 0)

    destination_port = int(float(normalized.get("destination_port") or 0))
    if not normalized.get("traffic_label"):
        normalized["traffic_label"] = infer_label_from_port(destination_port)

    for column in FEATURE_COLUMNS:
        normalized[column] = to_float(normalized.get(column, 0.0))
    return normalized


def first_present(row: Dict[str, Any], names: List[str], default: Any) -> Any:
    for name in names:
        if name in row and row[name] not in ("", None):
            return row[name]
    return default


def to_float(value: Any) -> float:
    try:
        text = str(value).replace(",", "").strip()
        if text in ("Infinity", "inf", "NaN", "nan", ""):
            return 0.0
        return float(text)
    except (TypeError, ValueError):
        return 0.0


def infer_label_from_port(port: int) -> str:
    if port in PORT_LABELS:
        return PORT_LABELS[port]
    if 6881 <= port <= 6999:
        return "P2P"
    if 27000 <= port <= 27100:
        return "Gaming"
    return "HTTPS" if port == 8443 else "HTTP"


def dataset_status() -> List[Dict[str, str]]:
    status = []
    for name, details in PUBLIC_DATASETS.items():
        directory = Path(details["directory"])
        csv_count = len(list(directory.glob("*.csv"))) if directory.exists() else 0
        status.append(
            {
                "name": name,
                "purpose": details["purpose"],
                "url": details["url"],
                "local_path": str(directory),
                "status": "available" if csv_count else "not downloaded",
                "csv_files": str(csv_count),
            }
        )
    sample = SAMPLE_DIR / "sample_flows.csv"
    status.append(
        {
            "name": "sample_flows",
            "purpose": "Small built-in application-classification dataset for demos/tests.",
            "url": "local",
            "local_path": str(sample),
            "status": "available" if sample.exists() else "missing",
            "csv_files": "1" if sample.exists() else "0",
        }
    )
    return status

