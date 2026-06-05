import csv
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence

from app.config import SAMPLE_DIR, ensure_directories, settings


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS packets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    interface TEXT,
    source_ip TEXT,
    destination_ip TEXT,
    source_port INTEGER,
    destination_port INTEGER,
    protocol TEXT NOT NULL,
    packet_length INTEGER NOT NULL,
    tcp_flags TEXT,
    ttl INTEGER,
    dns_query TEXT,
    raw_summary TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_packets_timestamp ON packets(timestamp);
CREATE INDEX IF NOT EXISTS idx_packets_source_ip ON packets(source_ip);
CREATE INDEX IF NOT EXISTS idx_packets_destination_ip ON packets(destination_ip);
CREATE INDEX IF NOT EXISTS idx_packets_dns_query ON packets(dns_query);

CREATE TABLE IF NOT EXISTS flows (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    flow_key TEXT NOT NULL UNIQUE,
    source_ip TEXT,
    destination_ip TEXT,
    source_port INTEGER,
    destination_port INTEGER,
    protocol TEXT NOT NULL,
    start_time TEXT NOT NULL,
    end_time TEXT NOT NULL,
    duration REAL NOT NULL,
    total_packets INTEGER NOT NULL,
    total_bytes INTEGER NOT NULL,
    avg_packet_size REAL NOT NULL,
    packets_per_second REAL NOT NULL,
    bytes_per_second REAL NOT NULL,
    predicted_label TEXT,
    classification_confidence REAL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_flows_flow_key ON flows(flow_key);
CREATE INDEX IF NOT EXISTS idx_flows_start_time ON flows(start_time);
CREATE INDEX IF NOT EXISTS idx_flows_source_ip ON flows(source_ip);

CREATE TABLE IF NOT EXISTS anomalies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    flow_id INTEGER,
    anomaly_type TEXT NOT NULL,
    anomaly_score INTEGER NOT NULL,
    detector_name TEXT NOT NULL,
    description TEXT NOT NULL,
    risk_level TEXT NOT NULL,
    explanation TEXT,
    suggested_action TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    fingerprint TEXT UNIQUE,
    FOREIGN KEY(flow_id) REFERENCES flows(id)
);

CREATE INDEX IF NOT EXISTS idx_anomalies_score ON anomalies(anomaly_score);
CREATE INDEX IF NOT EXISTS idx_anomalies_type ON anomalies(anomaly_type);

CREATE TABLE IF NOT EXISTS threats (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    flow_id INTEGER,
    threat_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    mitre_technique TEXT,
    mitre_name TEXT,
    evidence TEXT NOT NULL,
    explanation TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    fingerprint TEXT UNIQUE,
    FOREIGN KEY(flow_id) REFERENCES flows(id)
);

CREATE INDEX IF NOT EXISTS idx_threats_severity ON threats(severity);
CREATE INDEX IF NOT EXISTS idx_threats_type ON threats(threat_type);

CREATE TABLE IF NOT EXISTS indicators (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    indicator_type TEXT NOT NULL,
    indicator_value TEXT NOT NULL UNIQUE,
    threat_type TEXT NOT NULL,
    confidence INTEGER NOT NULL,
    source TEXT NOT NULL,
    description TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_indicators_value ON indicators(indicator_value);

CREATE TABLE IF NOT EXISTS models (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    model_type TEXT NOT NULL,
    algorithm TEXT NOT NULL,
    artifact_path TEXT NOT NULL,
    accuracy REAL,
    precision_score REAL,
    recall_score REAL,
    f1_score REAL,
    confusion_matrix_json TEXT,
    feature_importance_json TEXT,
    is_active INTEGER NOT NULL DEFAULT 0,
    trained_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_models_active ON models(is_active);

CREATE TABLE IF NOT EXISTS system_metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    metric_name TEXT NOT NULL,
    metric_value REAL NOT NULL,
    captured_at TEXT NOT NULL
);
"""


DEFAULT_IOCS = [
    {
        "indicator_type": "ip",
        "indicator_value": "203.0.113.66",
        "threat_type": "Known C2 Server",
        "confidence": 92,
        "source": "demo-threat-feed",
        "description": "Documentation-range demo C2 indicator used for interviews.",
    },
    {
        "indicator_type": "ip",
        "indicator_value": "198.51.100.23",
        "threat_type": "Malicious IP",
        "confidence": 88,
        "source": "demo-threat-feed",
        "description": "Documentation-range demo malicious IP indicator.",
    },
    {
        "indicator_type": "domain",
        "indicator_value": "c2-demo.example",
        "threat_type": "Known C2 Domain",
        "confidence": 95,
        "source": "demo-threat-feed",
        "description": "Demo domain for DNS IOC matching.",
    },
]


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def dict_from_row(row: sqlite3.Row) -> Dict[str, Any]:
    return {key: row[key] for key in row.keys()}


@contextmanager
def connect() -> Iterable[sqlite3.Connection]:
    ensure_directories()
    conn = sqlite3.connect(str(settings.database_path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    ensure_directories()
    with connect() as conn:
        conn.executescript(SCHEMA_SQL)
    seed_iocs(DEFAULT_IOCS)


def execute(query: str, params: Sequence[Any] = ()) -> int:
    with connect() as conn:
        cursor = conn.execute(query, params)
        return int(cursor.lastrowid)


def executemany(query: str, rows: Iterable[Sequence[Any]]) -> None:
    with connect() as conn:
        conn.executemany(query, rows)


def fetch_all(query: str, params: Sequence[Any] = ()) -> List[Dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute(query, params).fetchall()
    return [dict_from_row(row) for row in rows]


def fetch_one(query: str, params: Sequence[Any] = ()) -> Optional[Dict[str, Any]]:
    with connect() as conn:
        row = conn.execute(query, params).fetchone()
    return dict_from_row(row) if row else None


def insert_packet(packet: Dict[str, Any]) -> int:
    return execute(
        """
        INSERT INTO packets (
            timestamp, interface, source_ip, destination_ip, source_port,
            destination_port, protocol, packet_length, tcp_flags, ttl,
            dns_query, raw_summary
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            packet.get("timestamp"),
            packet.get("interface"),
            packet.get("source_ip"),
            packet.get("destination_ip"),
            packet.get("source_port"),
            packet.get("destination_port"),
            packet.get("protocol", "OTHER"),
            packet.get("packet_length", 0),
            packet.get("tcp_flags"),
            packet.get("ttl"),
            packet.get("dns_query"),
            packet.get("raw_summary"),
        ),
    )


def insert_packets(packets: Iterable[Dict[str, Any]]) -> int:
    rows = [
        (
            packet.get("timestamp"),
            packet.get("interface"),
            packet.get("source_ip"),
            packet.get("destination_ip"),
            packet.get("source_port"),
            packet.get("destination_port"),
            packet.get("protocol", "OTHER"),
            packet.get("packet_length", 0),
            packet.get("tcp_flags"),
            packet.get("ttl"),
            packet.get("dns_query"),
            packet.get("raw_summary"),
        )
        for packet in packets
    ]
    if not rows:
        return 0
    executemany(
        """
        INSERT INTO packets (
            timestamp, interface, source_ip, destination_ip, source_port,
            destination_port, protocol, packet_length, tcp_flags, ttl,
            dns_query, raw_summary
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        rows,
    )
    return len(rows)


def seed_iocs(indicators: Iterable[Dict[str, Any]]) -> None:
    rows = [
        (
            indicator["indicator_type"],
            indicator["indicator_value"].lower(),
            indicator["threat_type"],
            indicator["confidence"],
            indicator["source"],
            indicator.get("description"),   
        )
        for indicator in indicators
    ]
    executemany(
        """
        INSERT OR IGNORE INTO indicators (
            indicator_type, indicator_value, threat_type, confidence, source, description
        ) VALUES (?, ?, ?, ?, ?, ?)
        """,
        rows,
    )


def seed_iocs_from_csv(path: Path) -> int:
    if not path.exists():
        return 0
    with path.open(newline="") as handle:
        rows = list(csv.DictReader(handle))
    indicators = [
        {
            "indicator_type": row["indicator_type"],
            "indicator_value": row["indicator_value"],
            "threat_type": row.get("threat_type", "Threat Intelligence Match"),
            "confidence": int(row.get("confidence", "80")),
            "source": row.get("source", "local-csv"),
            "description": row.get("description", ""),
        }
        for row in rows
    ]
    seed_iocs(indicators)
    return len(indicators)


def reset_demo_data(include_models: bool = False) -> None:
    """Useful for demos and tests; intentionally does not remove IOC rows."""
    with connect() as conn:
        tables = ["packets", "flows", "anomalies", "threats", "system_metrics"]
        if include_models:
            tables.append("models")
        for table in tables:
            conn.execute(f"DELETE FROM {table}")
    sample_iocs = SAMPLE_DIR / "sample_iocs.csv"
    seed_iocs_from_csv(sample_iocs)
