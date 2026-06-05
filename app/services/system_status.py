import platform
from typing import Any, Dict

from app.config import settings
from app.database import fetch_one


def get_system_status() -> Dict[str, Any]:
    db_exists = settings.database_path.exists()
    latest_packet = fetch_one("SELECT timestamp FROM packets ORDER BY timestamp DESC LIMIT 1") if db_exists else None
    latest_model = fetch_one("SELECT trained_at FROM models ORDER BY trained_at DESC LIMIT 1") if db_exists else None
    return {
        "python_version": platform.python_version(),
        "database_path": str(settings.database_path),
        "database_exists": db_exists,
        "classifier_artifact_exists": settings.active_classifier_path.exists(),
        "anomaly_artifact_exists": settings.active_anomaly_path.exists(),
        "latest_packet_timestamp": latest_packet["timestamp"] if latest_packet else None,
        "latest_model_trained_at": latest_model["trained_at"] if latest_model else None,
    }

