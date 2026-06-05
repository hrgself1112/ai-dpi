from fastapi import APIRouter

from app.services.dashboard_service import (
    anomaly_trend,
    dashboard_stats,
    protocol_distribution,
    threat_timeline,
    top_talkers,
    traffic_timeline,
)
from app.services.system_status import get_system_status


router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])


@router.get("/stats")
def stats() -> dict:
    return dashboard_stats()


@router.get("/protocol-distribution")
def protocols() -> list:
    return protocol_distribution()


@router.get("/traffic-timeline")
def traffic() -> list:
    return traffic_timeline()


@router.get("/threat-timeline")
def threats() -> list:
    return threat_timeline()


@router.get("/anomaly-trend")
def anomalies() -> list:
    return anomaly_trend()


@router.get("/top-talkers")
def talkers() -> list:
    return top_talkers()


@router.get("/system-status")
def system_status() -> dict:
    return get_system_status()

