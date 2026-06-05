from fastapi import APIRouter, Query

from app.services.demo_data import load_demo_data
from app.services.pipeline import run_detection_pipeline


router = APIRouter(prefix="/api/demo", tags=["demo"])


@router.post("/load")
def load_demo(reset: bool = Query(default=True)) -> dict:
    return load_demo_data(reset=reset)


@router.post("/run-pipeline")
def run_pipeline() -> dict:
    return run_detection_pipeline()

