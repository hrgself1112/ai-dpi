from fastapi import APIRouter, Query

from app.database import fetch_all
from app.flows.flow_engine import reconstruct_flows
from app.ml.classifier import classify_stored_flows


router = APIRouter(tags=["flows"])


@router.get("/flows")
def list_flows(limit: int = Query(default=100, ge=1, le=5000), offset: int = Query(default=0, ge=0)) -> list:
    return fetch_all("SELECT * FROM flows ORDER BY start_time DESC LIMIT ? OFFSET ?", (limit, offset))


@router.post("/flows/rebuild")
def rebuild_flows() -> dict:
    rebuilt = reconstruct_flows()
    classified = classify_stored_flows()
    return {"flows_rebuilt": rebuilt, "flows_classified": classified}

