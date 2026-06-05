from __future__ import annotations

import json
import urllib.request
from pathlib import Path
from typing import Any

from .models import KevEntry

CISA_KEV_JSON_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
DEFAULT_CACHE = Path(".cache/known_exploited_vulnerabilities.json")
DEMO_CACHE = Path("demo-data/sample_kev_cache.json")


def _read_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def fetch_cisa_kev(cache_path: Path = DEFAULT_CACHE, timeout: int = 30) -> dict[str, Any]:
    """Download CISA KEV JSON and save it to a local cache."""
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    request = urllib.request.Request(
        CISA_KEV_JSON_URL,
        headers={"User-Agent": "kev-sentinel-ai/0.1 defensive-security-lab"},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        payload = response.read().decode("utf-8")
    data = json.loads(payload)
    cache_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return data


def load_kev_catalog(offline: bool = False, cache_path: Path = DEFAULT_CACHE) -> dict[str, KevEntry]:
    """Load KEV data from live CISA feed, local cache, or demo cache."""
    data: dict[str, Any]

    if not offline:
        try:
            data = fetch_cisa_kev(cache_path)
        except Exception as exc:  # safe fallback for demos and disconnected labs
            print(f"[warn] Live KEV update failed: {exc}. Falling back to cache/demo data.")
            if cache_path.exists():
                data = _read_json(cache_path)
            else:
                data = _read_json(DEMO_CACHE)
    else:
        if cache_path.exists():
            data = _read_json(cache_path)
        else:
            data = _read_json(DEMO_CACHE)

    vulnerabilities = data.get("vulnerabilities", [])
    entries = [KevEntry.from_cisa(item) for item in vulnerabilities]
    return {entry.cve_id.upper(): entry for entry in entries if entry.cve_id}


def summarize_new_entries(old_catalog: dict[str, KevEntry], new_catalog: dict[str, KevEntry]) -> list[KevEntry]:
    old_ids = set(old_catalog)
    return [entry for cve, entry in new_catalog.items() if cve not in old_ids]
