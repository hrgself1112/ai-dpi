from fastapi.testclient import TestClient

from app.config import settings
from app.database import init_db
from app.main import app


def test_dashboard_stats_endpoint(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "database_path", tmp_path / "test.sqlite3")
    init_db()

    client = TestClient(app)
    response = client.get("/api/dashboard/stats")

    assert response.status_code == 200
    payload = response.json()
    assert payload["packets_captured"] == 0
    assert payload["active_model"] == "Heuristic fallback"

