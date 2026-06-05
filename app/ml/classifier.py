from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import joblib

from app.config import settings
from app.database import execute, fetch_all
from app.features.extractor import extract_features, feature_vector
from app.ml.dataset_loader import infer_label_from_port


def load_classifier() -> Optional[Dict[str, Any]]:
    path = Path(settings.active_classifier_path)
    if not path.exists():
        return None
    return joblib.load(path)


def predict_features(features: Dict[str, float]) -> Dict[str, Any]:
    artifact = load_classifier()
    if not artifact:
        label = infer_label_from_port(int(features.get("destination_port", 0)))
        return {
            "label": label,
            "confidence": 0.62,
            "probabilities": {label: 0.62},
            "explanation": "No trained model artifact found; used transparent destination-port heuristic.",
        }

    vector = [feature_vector(features)]
    model = artifact["model"]
    raw_prediction = model.predict(vector)
    label_encoder = artifact.get("label_encoder")
    label = label_encoder.inverse_transform(raw_prediction)[0] if label_encoder else raw_prediction[0]
    probabilities = probabilities_for(model, vector, artifact["labels"], label_encoder)
    confidence = max(probabilities.values()) if probabilities else 0.0
    return {
        "label": str(label),
        "confidence": float(confidence),
        "probabilities": probabilities,
        "explanation": top_feature_reason(features),
    }


def probabilities_for(model: Any, vector: List[List[float]], labels: List[str], label_encoder: Any) -> Dict[str, float]:
    if not hasattr(model, "predict_proba"):
        return {}
    raw = model.predict_proba(vector)[0]
    output_labels = labels
    if label_encoder is not None:
        output_labels = list(label_encoder.inverse_transform(list(range(len(raw)))))
    return {str(label): float(probability) for label, probability in zip(output_labels, raw)}


def classify_stored_flows(limit: int = 1000) -> int:
    flows = fetch_all("SELECT * FROM flows ORDER BY start_time DESC LIMIT ?", (limit,))
    updated = 0
    for flow in flows:
        features = extract_features(flow)
        result = predict_features(features)
        execute(
            """
            UPDATE flows
            SET predicted_label = ?, classification_confidence = ?, updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (result["label"], result["confidence"], flow["id"]),
        )
        updated += 1
    return updated


def top_feature_reason(features: Dict[str, float]) -> str:
    port = int(features.get("destination_port", 0))
    rate = features.get("packet_rate", 0.0)
    bytes_per_second = features.get("bytes_per_second", 0.0)
    return (
        f"Prediction considered destination port {port}, packet rate {rate:.2f}/s, "
        f"and throughput {bytes_per_second:.2f} B/s."
    )

