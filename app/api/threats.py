from fastapi import APIRouter, Query

from app.database import fetch_all
from app.threats.engine import detect_threats, rules_summary
from app.threats.ioc import import_iocs


router = APIRouter(tags=["threats"])


@router.get("/threats")
def list_threats(limit: int = Query(default=100, ge=1, le=5000), offset: int = Query(default=0, ge=0)) -> list:
    return fetch_all("SELECT * FROM threats ORDER BY created_at DESC LIMIT ? OFFSET ?", (limit, offset))


@router.post("/threats/detect")
def run_threat_detection() -> dict:
    return {"threats_created": detect_threats()}


@router.get("/threats/rules")
def list_rules() -> list:
    return rules_summary()


@router.get("/threats/iocs")
def list_iocs() -> list:
    return fetch_all("SELECT * FROM indicators ORDER BY indicator_type, indicator_value")


@router.post("/threats/import-iocs")
def import_ioc_csv(path: str) -> dict:
    return {"indicators_imported": import_iocs(path)}

