import json
from typing import Optional

from fastapi import APIRouter, Query

from app.database import fetch_all, fetch_one
from app.ml.anomaly import train_isolation_forest
from app.ml.dataset_loader import dataset_status
from app.ml.train import train_models


router = APIRouter(tags=["models"])


@router.get("/models")
def list_models() -> list:
    return fetch_all("SELECT * FROM models ORDER BY trained_at DESC")


@router.post("/models/train")
def train_traffic_models(dataset: Optional[str] = Query(default=None)) -> dict:
    return train_models(dataset)


@router.post("/models/train-anomaly")
def train_anomaly_model(dataset: Optional[str] = Query(default=None)) -> dict:
    return train_isolation_forest(dataset)


@router.get("/models/datasets")
def datasets() -> list:
    return dataset_status()


@router.get("/models/feature-importance")
def feature_importance(limit: int = Query(default=10, ge=1, le=25)) -> dict:
    row = fetch_one(
        """
        SELECT algorithm, feature_importance_json
        FROM models
        WHERE model_type = ? AND is_active = 1
        ORDER BY trained_at DESC
        LIMIT 1
        """,
        ("traffic_classifier",),
    )
    if not row or not row.get("feature_importance_json"):
        return {"algorithm": "none", "features": []}

    importance = json.loads(row["feature_importance_json"])
    features = [
        {"feature": name, "importance": float(score)}
        for name, score in sorted(importance.items(), key=lambda item: item[1], reverse=True)[:limit]
    ]
    return {"algorithm": row["algorithm"], "features": features}
