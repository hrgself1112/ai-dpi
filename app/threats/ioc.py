from typing import Dict, List, Optional

from app.database import fetch_all, seed_iocs_from_csv


def load_indicators() -> List[Dict]:
    return fetch_all("SELECT * FROM indicators")


def find_indicator(value: Optional[str], indicator_type: str, indicators: List[Dict]) -> Optional[Dict]:
    if not value:
        return None
    needle = value.lower()
    for indicator in indicators:
        if indicator["indicator_type"] == indicator_type and indicator["indicator_value"].lower() == needle:
            return indicator
    return None


def import_iocs(path: str) -> int:
    from pathlib import Path

    return seed_iocs_from_csv(Path(path))

