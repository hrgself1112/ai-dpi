from fastapi import APIRouter, Query

from app.database import fetch_all
from app.ml.anomaly import detect_anomalies


router = APIRouter(tags=["anomalies"])


@router.get("/anomalies")
def list_anomalies(limit: int = Query(default=100, ge=1, le=5000), offset: int = Query(default=0, ge=0)) -> list:
    return fetch_all("SELECT * FROM anomalies ORDER BY created_at DESC LIMIT ? OFFSET ?", (limit, offset))


@router.post("/anomalies/detect")
def run_anomaly_detection() -> dict:
    return {"anomalies_created": detect_anomalies()}

