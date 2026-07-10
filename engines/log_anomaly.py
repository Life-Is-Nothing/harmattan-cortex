"""
Auth / syslog anomaly detection with IsolationForest + rules.
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from datetime import datetime
from typing import Any

import numpy as np

from core.model_store import try_load

# Common auth log patterns
RE_SSH_FAIL = re.compile(
    r"Failed password for (?:invalid user )?(\S+) from ([\d.]+)",
    re.I,
)
RE_SSH_OK = re.compile(
    r"Accepted (?:password|publickey) for (\S+) from ([\d.]+)",
    re.I,
)
RE_SUDO = re.compile(r"sudo:.*?USER=(\S+).*?COMMAND=(.+)", re.I)
RE_INVALID = re.compile(r"Invalid user (\S+) from ([\d.]+)", re.I)
RE_BREAKIN = re.compile(r"POSSIBLE BREAK-IN|authentication failure|BREAK-IN ATTEMPT", re.I)


def parse_line(line: str) -> dict[str, Any]:
    line = line.strip()
    ev = {
        "raw": line,
        "user": None,
        "ip": None,
        "event": "other",
        "failed": 0,
        "success": 0,
        "invalid_user": 0,
        "sudo": 0,
        "breakin": 0,
        "hour": 12,
        "is_root": 0,
    }
    # hour from syslog
    m = re.match(r"\w+\s+\d+\s+(\d{2}):", line)
    if m:
        ev["hour"] = int(m.group(1))

    if RE_BREAKIN.search(line):
        ev["breakin"] = 1
        ev["event"] = "breakin"

    m = RE_SSH_FAIL.search(line)
    if m:
        ev["user"], ev["ip"] = m.group(1), m.group(2)
        ev["failed"] = 1
        ev["event"] = "ssh_fail"
        if ev["user"] in ("root", "admin"):
            ev["is_root"] = 1
        return ev

    m = RE_INVALID.search(line)
    if m:
        ev["user"], ev["ip"] = m.group(1), m.group(2)
        ev["invalid_user"] = 1
        ev["failed"] = 1
        ev["event"] = "invalid_user"
        return ev

    m = RE_SSH_OK.search(line)
    if m:
        ev["user"], ev["ip"] = m.group(1), m.group(2)
        ev["success"] = 1
        ev["event"] = "ssh_ok"
        if ev["user"] in ("root", "admin"):
            ev["is_root"] = 1
        return ev

    m = RE_SUDO.search(line)
    if m:
        ev["user"] = m.group(1)
        ev["sudo"] = 1
        ev["event"] = "sudo"
        return ev

    return ev


def aggregate_features(events: list[dict]) -> tuple[list[dict], np.ndarray]:
    """Aggregate by IP for anomaly scoring."""
    by_ip: dict[str, list] = defaultdict(list)
    for e in events:
        ip = e.get("ip") or "unknown"
        by_ip[ip].append(e)

    rows = []
    X = []
    for ip, evs in by_ip.items():
        fails = sum(e["failed"] for e in evs)
        oks = sum(e["success"] for e in evs)
        inv = sum(e["invalid_user"] for e in evs)
        sudo = sum(e["sudo"] for e in evs)
        brk = sum(e["breakin"] for e in evs)
        roots = sum(e["is_root"] for e in evs)
        hours = [e["hour"] for e in evs]
        night = sum(1 for h in hours if h < 6 or h >= 22)
        users = len({e["user"] for e in evs if e.get("user")})
        feat = [
            float(len(evs)),
            float(fails),
            float(oks),
            float(inv),
            float(sudo),
            float(brk),
            float(roots),
            float(night),
            float(users),
            float(fails / max(1, oks + fails)),
        ]
        X.append(feat)
        rows.append(
            {
                "ip": ip,
                "events": len(evs),
                "failed": fails,
                "success": oks,
                "invalid_user": inv,
                "sudo": sudo,
                "breakin": brk,
                "root_attempts": roots,
                "night_events": night,
                "unique_users": users,
                "sample": [e["raw"][:120] for e in evs[:3]],
            }
        )
    return rows, np.array(X, dtype=float) if X else np.zeros((0, 10))


def analyze_logs(text: str) -> dict[str, Any]:
    lines = [ln for ln in text.splitlines() if ln.strip()]
    events = [parse_line(ln) for ln in lines]
    rows, X = aggregate_features(events)

    if len(rows) == 0:
        return {
            "ok": True,
            "lines": 0,
            "ips": [],
            "alerts": [],
            "summary": "Aucune ligne exploitable",
        }

    model = try_load("log_anomaly")
    scores = []
    labels = []

    if model is not None and len(X) >= 1:
        try:
            pred = model.predict(X)  # -1 anomaly
            decision = model.decision_function(X)
            for p, d in zip(pred, decision):
                # higher anomaly score 0-100
                sc = float(max(0, min(100, (-d + 0.2) * 100)))
                scores.append(sc)
                labels.append("anomaly" if p == -1 or sc >= 50 else "normal")
            method = "isolation_forest"
        except Exception:
            scores, labels, method = _heuristic(X, rows)
    else:
        scores, labels, method = _heuristic(X, rows)

    ips = []
    alerts = []
    for row, sc, lab in zip(rows, scores, labels):
        reasons = []
        if row["failed"] >= 5:
            reasons.append(f"{row['failed']} échecs auth")
        if row["invalid_user"]:
            reasons.append("utilisateurs invalides")
        if row["root_attempts"]:
            reasons.append("tentatives root/admin")
        if row["night_events"] >= 3:
            reasons.append("activité de nuit")
        if row["breakin"]:
            reasons.append("signature break-in")
        item = {
            **row,
            "anomaly_score": round(sc, 1),
            "label": lab,
            "reasons": reasons,
        }
        ips.append(item)
        if lab == "anomaly" or sc >= 50 or row["failed"] >= 8:
            alerts.append(item)

    ips.sort(key=lambda x: -x["anomaly_score"])
    return {
        "ok": True,
        "lines": len(lines),
        "ip_count": len(ips),
        "alert_count": len(alerts),
        "method": method,
        "ips": ips,
        "alerts": alerts[:50],
        "event_types": dict(Counter(e["event"] for e in events)),
    }


def _heuristic(X: np.ndarray, rows: list) -> tuple[list, list, str]:
    scores = []
    labels = []
    for i, row in enumerate(rows):
        sc = (
            row["failed"] * 6
            + row["invalid_user"] * 8
            + row["root_attempts"] * 10
            + row["breakin"] * 30
            + row["night_events"] * 3
            + (20 if row["failed"] > 0 and row["success"] == 0 and row["failed"] > 3 else 0)
        )
        sc = min(100.0, float(sc))
        scores.append(sc)
        labels.append("anomaly" if sc >= 45 else "normal")
    return scores, labels, "heuristic"


SAMPLE_LOG = """\
Mar 10 03:14:01 gateway sshd[1201]: Failed password for root from 203.0.113.50 port 52211 ssh2
Mar 10 03:14:03 gateway sshd[1202]: Failed password for root from 203.0.113.50 port 52212 ssh2
Mar 10 03:14:05 gateway sshd[1203]: Failed password for admin from 203.0.113.50 port 52213 ssh2
Mar 10 03:14:07 gateway sshd[1204]: Invalid user oracle from 203.0.113.50 port 52214
Mar 10 03:14:09 gateway sshd[1205]: Failed password for invalid user oracle from 203.0.113.50 port 52215 ssh2
Mar 10 03:14:11 gateway sshd[1206]: Failed password for root from 203.0.113.50 port 52216 ssh2
Mar 10 03:14:15 gateway sshd[1207]: Failed password for root from 203.0.113.50 port 52217 ssh2
Mar 10 03:14:18 gateway sshd[1208]: Failed password for ubuntu from 203.0.113.50 port 52218 ssh2
Mar 10 03:14:22 gateway sshd[1209]: Failed password for root from 203.0.113.50 port 52219 ssh2
Mar 10 03:14:25 gateway sshd[1210]: message repeated 3 times
Mar 10 09:01:12 gateway sshd[2201]: Accepted publickey for alice from 192.168.1.40 port 50122 ssh2
Mar 10 09:15:00 gateway sudo: alice : USER=root ; COMMAND=/usr/bin/apt update
Mar 10 10:00:01 gateway sshd[2301]: Accepted password for bob from 192.168.1.55 port 44821 ssh2
Mar 10 11:22:10 gateway sshd[2401]: Failed password for bob from 192.168.1.55 port 44830 ssh2
"""
