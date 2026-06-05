from pathlib import Path
from typing import Optional


BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
DATASETS_DIR = BASE_DIR / "datasets"
SAMPLE_DIR = DATA_DIR / "sample"
ARTIFACT_DIR = BASE_DIR / "app" / "ml" / "artifacts"
STATIC_DIR = BASE_DIR / "app" / "static"
TEMPLATE_DIR = BASE_DIR / "app" / "templates"


class Settings:
    """Small explicit settings object keeps this project interview-readable."""

    app_name: str = "AI-Powered DPI Platform"
    database_path: Path = DATA_DIR / "dpi.sqlite3"
    default_capture_seconds: int = 10
    default_packet_limit: int = 500
    large_transfer_bytes: int = 25_000_000
    port_scan_unique_ports: int = 20
    connection_burst_threshold: int = 60
    excessive_dns_threshold: int = 25
    anomaly_threshold: int = 65
    active_classifier_path: Path = ARTIFACT_DIR / "traffic_classifier.joblib"
    active_anomaly_path: Path = ARTIFACT_DIR / "isolation_forest.joblib"

    def resolve_dataset(self, path: Optional[str]) -> Path:
        if path:
            return Path(path).expanduser().resolve()
        return SAMPLE_DIR / "sample_flows.csv"


settings = Settings()


def ensure_directories() -> None:
    for path in (DATA_DIR, SAMPLE_DIR, ARTIFACT_DIR, DATASETS_DIR):
        path.mkdir(parents=True, exist_ok=True)

