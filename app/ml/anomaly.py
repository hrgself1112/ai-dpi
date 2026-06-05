import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import joblib
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from app.config import settings
from app.database import execute, fetch_all, init_db
from app.explanations.explanation_service import explain_anomaly
from app.features.extractor import FEATURE_COLUMNS, extract_features, matrix_from_feature_rows
from app.ml.dataset_loader import load_training_rows


def train_isolation_forest(dataset_path: Optional[str] = None) -> Dict[str, Any]:
    init_db()
    feature_rows, _ = load_training_rows(dataset_path)
    x = matrix_from_feature_rows(feature_rows)
    model = Pipeline(
        [
            ("scaler", StandardScaler()),
            (
                "isolation_forest",
                IsolationForest(n_estimators=160, contamination=0.08, random_state=42),
            ),
        ]
    )
    model.fit(x)
    settings.active_anomaly_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"model": model}, settings.active_anomaly_path)
    execute(
        """
        INSERT INTO models (
            name, model_type, algorithm, artifact_path, is_active, trained_at
        ) VALUES (?, ?, ?, ?, 1, ?)
        """,
        (
            "Isolation Forest Anomaly Detector",
            "anomaly_detector",
            "Isolation Forest",
            str(settings.active_anomaly_path),
            datetime.now(timezone.utc).isoformat(),
        ),
    )
    return {"artifact_path": str(settings.active_anomaly_path), "training_rows": len(x)}


def load_anomaly_model() -> Optional[Dict[str, Any]]:
    path = Path(settings.active_anomaly_path)
    if not path.exists():
        return None
    return joblib.load(path)


def score_features(features: Dict[str, float]) -> int:
    artifact = load_anomaly_model()
    if not artifact:
        return heuristic_score(features)
    model = artifact["model"]
    raw_score = float(model.decision_function([[features[column] for column in FEATURE_COLUMNS]])[0])
    score = int(max(0, min(100, 50 - raw_score * 120)))
    return max(score, heuristic_score(features))


def heuristic_score(features: Dict[str, float]) -> int:
    score = 0
    if features.get("packet_rate", 0) > 500:
        score += 35
    if features.get("bytes_per_second", 0) > 5_000_000:
        score += 35
    if features.get("tcp_syn_count", 0) > 20 and features.get("tcp_ack_count", 0) < 5:
        score += 30
    if features.get("byte_count", 0) > settings.large_transfer_bytes:
        score += 35
    return min(score, 100)


def anomaly_type(features: Dict[str, float]) -> str:
    if features.get("tcp_syn_count", 0) > 20 and features.get("tcp_ack_count", 0) < 5:
        return "Brute Force or SYN Flood Pattern"
    if features.get("bytes_per_second", 0) > 5_000_000 or features.get("byte_count", 0) > settings.large_transfer_bytes:
        return "Data Exfiltration Pattern"
    if features.get("packet_rate", 0) > 500:
        return "DDoS Pattern"
    return "Statistical Outlier"


def risk_level(score: int) -> str:
    if score >= 90:
        return "Critical"
    if score >= 75:
        return "High"
    if score >= 55:
        return "Medium"
    return "Low"


def detect_anomalies(limit: int = 1000) -> int:
    flows = fetch_all("SELECT * FROM flows ORDER BY start_time DESC LIMIT ?", (limit,))
    inserted = 0
    for flow in flows:
        features = extract_features(flow)
        score = score_features(features)
        if score < settings.anomaly_threshold:
            continue
        kind = anomaly_type(features)
        explanation = explain_anomaly(flow, kind, score, features)
        fingerprint = f"anomaly:{flow['id']}:{kind}:{score // 10}"
        execute(
            """
            INSERT OR IGNORE INTO anomalies (
                flow_id, anomaly_type, anomaly_score, detector_name, description,
                risk_level, explanation, suggested_action, fingerprint
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                flow["id"],
                kind,
                score,
                "Isolation Forest + Heuristics",
                explanation["what_happened"],
                risk_level(score),
                explanation["why_detected"],
                explanation["suggested_action"],
                fingerprint,
            ),
        )
        inserted += 1
    return inserted


def main() -> None:
    parser = argparse.ArgumentParser(description="Train DPI anomaly detector.")
    parser.add_argument("--dataset", help="Path to a prepared flow CSV.", default=None)
    args = parser.parse_args()
    print(json.dumps(train_isolation_forest(args.dataset), indent=2))


if __name__ == "__main__":
    main()
