"""Push Cortex verdicts to SAHEL SHIELD."""
from __future__ import annotations

import json
import urllib.request
from typing import Any

from core.config import SAHEL_URL


def push_alert(
    title: str,
    severity: str,
    src: str = "cortex",
    dst: str = "",
    detail: str = "",
    module: str = "cortex",
    sahel_url: str | None = None,
    extra: dict | None = None,
) -> dict[str, Any]:
    base = (sahel_url or SAHEL_URL).rstrip("/")
    # Sahel accepts persist via import or we use a lightweight events path
    payload = {
        "format": "cortex-alert",
        "source": "harmattan-cortex",
        "hosts": [],
        "alert": {
            "title": title,
            "severity": severity,
            "src": src,
            "dst": dst or "—",
            "module": module,
            "findings": [{"title": detail or title, "rule": "cortex", "detail": detail}],
            **(extra or {}),
        },
    }
    # Prefer a dedicated path; fall back to events-like POST body for import
    for path in ("/api/import/harmattan", "/api/events"):
        try:
            # wrap alert as info inventory + raw fields Sahel can store
            body_obj = {
                "format": "cortex-to-sahel",
                "source": "harmattan-cortex",
                "hosts": [{"ip": src, "role": "cortex_ioc", "hostname": title[:80]}],
                "cortex_alert": payload["alert"],
                "version": "2.0.0",
            }
            body = json.dumps(body_obj).encode()
            req = urllib.request.Request(
                base + path,
                data=body,
                headers={"Content-Type": "application/json", "User-Agent": "HARMATTAN-Cortex/2"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                if 200 <= resp.status < 300:
                    return {"ok": True, "via": path, "url": base + path}
        except Exception as e:
            last = str(e)
            continue
    return {"ok": False, "message": last if "last" in dir() else "unreachable", "url": base}


def severity_from_score(score: float, label: str = "") -> str:
    lab = (label or "").lower()
    if lab in ("phishing", "malicious", "attack", "beacon") or score >= 70:
        return "élevée"
    if lab in ("suspect", "suspicious", "anomaly", "periodic") or score >= 45:
        return "moyenne"
    if score >= 25:
        return "faible"
    return "info"
