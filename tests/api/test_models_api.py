import json

from fastapi.testclient import TestClient

from app.config import settings
from app.database import execute, init_db
from app.main import app


def test_feature_importance_endpoint_returns_ranked_features(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "database_path", tmp_path / "models.sqlite3")
    init_db()
    execute(
        """
        INSERT INTO models (
            name, model_type, algorithm, artifact_path, accuracy, f1_score,
            feature_importance_json, is_active, trained_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)
        """,
        (
            "Traffic Classifier - Test",
            "traffic_classifier",
            "Random Forest",
            "artifact.joblib",
            0.95,
            0.94,
            json.dumps({"packet_rate": 0.2, "destination_port": 0.5}),
            "2026-06-01T00:00:00+00:00",
        ),
    )

    client = TestClient(app)
    response = client.get("/models/feature-importance")

    assert response.status_code == 200
    payload = response.json()
    assert payload["algorithm"] == "Random Forest"
    assert payload["features"][0] == {"feature": "destination_port", "importance": 0.5}

