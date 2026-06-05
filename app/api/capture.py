from typing import Optional

from fastapi import APIRouter, File, HTTPException, Query, UploadFile

from app.capture.live_capture import capture_live_packets
from app.capture.pcap_ingest import ingest_pcap_bytes
from app.services.pipeline import run_detection_pipeline


router = APIRouter(prefix="/capture", tags=["capture"])


@router.post("/start")
def start_capture(
    interface: Optional[str] = Query(default=None),
    duration_seconds: int = Query(default=10, ge=1, le=60),
    packet_limit: int = Query(default=500, ge=1, le=5000),
) -> dict:
    try:
        result = capture_live_packets(interface=interface, duration_seconds=duration_seconds, packet_limit=packet_limit)
        result.update(run_detection_pipeline())
        return result
    except RuntimeError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except PermissionError:
        raise HTTPException(status_code=403, detail="Live capture usually requires elevated privileges.")


@router.post("/stop")
def stop_capture() -> dict:
    return {
        "status": "no background capture running",
        "message": "v1 uses bounded synchronous capture windows, so there is no worker to stop.",
    }


@router.post("/upload-pcap")
async def upload_pcap(file: UploadFile = File(...)) -> dict:
    content = await file.read()
    if not content:
        raise HTTPException(status_code=400, detail="Uploaded PCAP file is empty.")
    try:
        packet_count = ingest_pcap_bytes(content, interface=file.filename or "pcap-upload")
    except RuntimeError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    result = {"stored_packets": packet_count, "filename": file.filename}
    result.update(run_detection_pipeline())
    return result

