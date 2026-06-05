from fastapi import APIRouter, Query

from app.database import fetch_all


router = APIRouter(tags=["packets"])


@router.get("/packets")
def list_packets(limit: int = Query(default=100, ge=1, le=5000), offset: int = Query(default=0, ge=0)) -> list:
    return fetch_all("SELECT * FROM packets ORDER BY timestamp DESC LIMIT ? OFFSET ?", (limit, offset))

