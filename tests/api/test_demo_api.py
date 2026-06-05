from fastapi.testclient import TestClient

from app.config import settings
from app.database import init_db
from app.main import app


def test_demo_loader_populates_dashboard(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "database_path", tmp_path / "demo.sqlite3")
    init_db()

    client = TestClient(app)
    response = client.post("/api/demo/load")

    assert response.status_code == 200
    payload = response.json()
    assert payload["packets_loaded"] > 300
    assert payload["flows_rebuilt"] > 50
    assert payload["threats_created"] >= 5

    stats = client.get("/api/dashboard/stats").json()
    assert stats["packets_captured"] == payload["packets_loaded"]
    assert stats["active_flows"] == payload["flows_rebuilt"]

