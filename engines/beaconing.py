"""
Beaconing / C2-like detection from connection timelines.
Input: list of {ts, src, dst, dport?} or intervals.
"""
from __future__ import annotations

import statistics
from typing import Any


def analyze_events(events: list[dict], min_points: int = 5) -> dict[str, Any]:
    """
    Group by (src,dst[,dport]) and look for regular intervals.
    Low coefficient of variation of deltas → beacon-like.
    """
    flows: dict[tuple, list[float]] = {}
    for e in events:
        try:
            ts = float(e.get("ts") or e.get("time") or 0)
        except (TypeError, ValueError):
            continue
        src = e.get("src") or e.get("source") or ""
        dst = e.get("dst") or e.get("destination") or ""
        dport = e.get("dport") or e.get("port") or 0
        if not src or not dst:
            continue
        key = (str(src), str(dst), int(dport) if dport else 0)
        flows.setdefault(key, []).append(ts)

    beacons = []
    for key, times in flows.items():
        times = sorted(set(times))
        if len(times) < min_points:
            continue
        deltas = [times[i + 1] - times[i] for i in range(len(times) - 1)]
        deltas = [d for d in deltas if d > 0]
        if len(deltas) < min_points - 1:
            continue
        mean = statistics.mean(deltas)
        if mean <= 0:
            continue
        try:
            stdev = statistics.pstdev(deltas)
        except statistics.StatisticsError:
            stdev = 0.0
        cv = stdev / mean  # coefficient of variation
        # score: lower CV + enough samples
        regularity = max(0.0, 1.0 - min(1.0, cv * 2))
        score = min(100.0, regularity * 80 + min(20, len(times)))
        if score < 35:
            continue
        beacons.append(
            {
                "src": key[0],
                "dst": key[1],
                "dport": key[2] or None,
                "events": len(times),
                "mean_interval_s": round(mean, 2),
                "stdev_s": round(stdev, 2),
                "cv": round(cv, 4),
                "score": round(score, 1),
                "label": "beacon" if score >= 55 else "periodic",
                "span_s": round(times[-1] - times[0], 1),
            }
        )
    beacons.sort(key=lambda x: -x["score"])
    return {
        "ok": True,
        "flow_count": len(flows),
        "beacon_count": len(beacons),
        "beacons": beacons[:50],
        "method": "interval_cv",
        "hint": "Faible variation des intervalles = beaconing possible (C2)",
    }


def demo_events() -> list[dict]:
    """Synthetic beacon every 60s + noise."""
    base = 1_700_000_000
    out = []
    for i in range(12):
        out.append({"ts": base + i * 60 + (1 if i % 5 == 0 else 0), "src": "10.0.0.9", "dst": "198.51.100.8", "dport": 443})
    # noise random
    out.append({"ts": base + 10, "src": "10.0.0.2", "dst": "1.1.1.1", "dport": 53})
    out.append({"ts": base + 400, "src": "10.0.0.2", "dst": "8.8.8.8", "dport": 53})
    return out
