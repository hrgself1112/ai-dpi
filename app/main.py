from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from app.api import anomalies, capture, dashboard, demo, flows, models, packets, threats
from app.config import STATIC_DIR, TEMPLATE_DIR, settings
from app.database import init_db


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    yield


app = FastAPI(
    title=settings.app_name,
    description="Monolithic AI-powered Deep Packet Inspection demo platform.",
    version="1.0.0",
    lifespan=lifespan,
)

templates = Jinja2Templates(directory=str(TEMPLATE_DIR))
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/", response_class=HTMLResponse)
def dashboard_page(request: Request) -> HTMLResponse:
    return templates.TemplateResponse("dashboard.html", {"request": request, "active_page": "dashboard"})


@app.get("/traffic", response_class=HTMLResponse)
def traffic_page(request: Request) -> HTMLResponse:
    return templates.TemplateResponse("traffic.html", {"request": request, "active_page": "traffic"})


@app.get("/anomalies-view", response_class=HTMLResponse)
def anomalies_page(request: Request) -> HTMLResponse:
    return templates.TemplateResponse("anomalies.html", {"request": request, "active_page": "anomalies"})


@app.get("/threats-view", response_class=HTMLResponse)
def threats_page(request: Request) -> HTMLResponse:
    return templates.TemplateResponse("threats.html", {"request": request, "active_page": "threats"})


@app.get("/models-view", response_class=HTMLResponse)
def models_page(request: Request) -> HTMLResponse:
    return templates.TemplateResponse("models.html", {"request": request, "active_page": "models"})


@app.get("/status", response_class=HTMLResponse)
def status_page(request: Request) -> HTMLResponse:
    return templates.TemplateResponse("status.html", {"request": request, "active_page": "status"})


app.include_router(capture.router)
app.include_router(packets.router)
app.include_router(flows.router)
app.include_router(anomalies.router)
app.include_router(threats.router)
app.include_router(models.router)
app.include_router(dashboard.router)
app.include_router(demo.router)
