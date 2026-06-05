from typing import Any, Dict, List

from app.database import fetch_all, fetch_one


def dashboard_stats() -> Dict[str, Any]:
    active_model = fetch_one(
        "SELECT algorithm, accuracy, f1_score, trained_at FROM models WHERE model_type = ? AND is_active = 1 ORDER BY trained_at DESC LIMIT 1",
        ("traffic_classifier",),
    )
    return {
        "packets_captured": scalar("SELECT COUNT(*) AS value FROM packets"),
        "active_flows": scalar("SELECT COUNT(*) AS value FROM flows"),
        "threat_count": scalar("SELECT COUNT(*) AS value FROM threats"),
        "anomaly_count": scalar("SELECT COUNT(*) AS value FROM anomalies"),
        "model_accuracy": round(float(active_model["accuracy"] or 0) * 100, 2) if active_model else 0.0,
        "active_model": active_model["algorithm"] if active_model else "Heuristic fallback",
    }


def protocol_distribution() -> List[Dict[str, Any]]:
    return fetch_all(
        """
        SELECT protocol AS label, COUNT(*) AS value
        FROM packets
        GROUP BY protocol
        ORDER BY value DESC
        """
    )


def traffic_timeline() -> List[Dict[str, Any]]:
    return fetch_all(
        """
        SELECT substr(timestamp, 1, 16) AS bucket, COUNT(*) AS packets, SUM(packet_length) AS bytes
        FROM packets
        GROUP BY bucket
        ORDER BY bucket ASC
        LIMIT 120
        """
    )


def threat_timeline() -> List[Dict[str, Any]]:
    return fetch_all(
        """
        SELECT substr(created_at, 1, 16) AS bucket, COUNT(*) AS threats
        FROM threats
        GROUP BY bucket
        ORDER BY bucket ASC
        LIMIT 120
        """
    )


def anomaly_trend() -> List[Dict[str, Any]]:
    return fetch_all(
        """
        SELECT substr(created_at, 1, 16) AS bucket, COUNT(*) AS anomalies, AVG(anomaly_score) AS avg_score
        FROM anomalies
        GROUP BY bucket
        ORDER BY bucket ASC
        LIMIT 120
        """
    )


def top_talkers(limit: int = 10) -> List[Dict[str, Any]]:
    return fetch_all(
        """
        SELECT source_ip, SUM(total_bytes) AS bytes, SUM(total_packets) AS packets
        FROM flows
        GROUP BY source_ip
        ORDER BY bytes DESC
        LIMIT ?
        """,
        (limit,),
    )


def scalar(query: str) -> int:
    row = fetch_one(query)
    return int(row["value"] or 0) if row else 0

