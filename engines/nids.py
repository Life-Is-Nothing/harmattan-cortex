"""
Network intrusion detection — NSL-KDD style traffic classifier.
Binary: normal vs attack (+ multi-class attack family when available).
"""
from __future__ import annotations

from typing import Any

import numpy as np

from core.model_store import try_load, load_meta

# Core numeric features used for inference (subset of NSL-KDD)
NUMERIC_FEATURES = [
    "duration",
    "src_bytes",
    "dst_bytes",
    "wrong_fragment",
    "urgent",
    "hot",
    "num_failed_logins",
    "logged_in",
    "num_compromised",
    "root_shell",
    "su_attempted",
    "num_root",
    "num_file_creations",
    "num_shells",
    "num_access_files",
    "count",
    "srv_count",
    "serror_rate",
    "srv_serror_rate",
    "rerror_rate",
    "srv_rerror_rate",
    "same_srv_rate",
    "diff_srv_rate",
    "srv_diff_host_rate",
    "dst_host_count",
    "dst_host_srv_count",
    "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate",
    "dst_host_srv_serror_rate",
    "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate",
]

# Protocol / service / flag one-hot top values
PROTOCOLS = ["tcp", "udp", "icmp"]
SERVICES = [
    "http", "private", "domain_u", "smtp", "ftp_data", "eco_i", "other",
    "ecr_i", "telnet", "finger", "ftp", "auth", "pop_3", "time", "urp_i",
]
FLAGS = ["SF", "S0", "REJ", "RSTR", "RSTO", "SH", "S1", "S2", "S3", "OTH"]

ATTACK_FAMILIES = {
    "dos": {"back", "land", "neptune", "pod", "smurf", "teardrop", "apache2", "udpstorm", "processtable", "mailbomb"},
    "probe": {"satan", "ipsweep", "nmap", "portsweep", "mscan", "saint"},
    "r2l": {"guess_passwd", "ftp_write", "imap", "phf", "multihop", "warezmaster", "warezclient", "spy", "xlock", "xsnoop", "snmpguess", "snmpgetattack", "httptunnel", "sendmail", "named"},
    "u2r": {"buffer_overflow", "loadmodule", "rootkit", "perl", "sqlattack", "xterm", "ps"},
}


def feature_vector(record: dict) -> list[float]:
    """Build fixed-length vector from a connection record dict."""
    vec = []
    for k in NUMERIC_FEATURES:
        try:
            vec.append(float(record.get(k, 0) or 0))
        except (TypeError, ValueError):
            vec.append(0.0)

    proto = str(record.get("protocol_type", "tcp")).lower()
    for p in PROTOCOLS:
        vec.append(1.0 if proto == p else 0.0)

    svc = str(record.get("service", "other")).lower()
    for s in SERVICES:
        vec.append(1.0 if svc == s else 0.0)
    # unknown service bucket
    vec.append(0.0 if svc in SERVICES else 1.0)

    flag = str(record.get("flag", "SF")).upper()
    for f in FLAGS:
        vec.append(1.0 if flag == f else 0.0)
    return vec


def feature_names() -> list[str]:
    names = list(NUMERIC_FEATURES)
    names += [f"proto_{p}" for p in PROTOCOLS]
    names += [f"svc_{s}" for s in SERVICES] + ["svc_other"]
    names += [f"flag_{f}" for f in FLAGS]
    return names


def predict_record(record: dict) -> dict[str, Any]:
    model = try_load("nids")
    meta = load_meta("nids") if model else {}
    X = np.array([feature_vector(record)])

    if model is None:
        # lightweight heuristic when untrained
        score = 0.0
        reasons = []
        if float(record.get("serror_rate") or 0) > 0.5:
            score += 30
            reasons.append("taux d'erreurs SYN élevé")
        if float(record.get("count") or 0) > 200:
            score += 25
            reasons.append("beaucoup de connexions vers la même destination")
        if str(record.get("flag", "")).upper() == "S0":
            score += 20
            reasons.append("flag S0 (scan/syn flood possible)")
        if float(record.get("dst_host_serror_rate") or 0) > 0.5:
            score += 20
            reasons.append("erreurs host destination élevées")
        label = "attack" if score >= 40 else "normal"
        return {
            "label": label,
            "score": min(100.0, score),
            "family": "unknown" if label == "attack" else "normal",
            "reasons": reasons,
            "method": "heuristic",
            "ml_available": False,
        }

    try:
        proba = model.predict_proba(X)[0]
        classes = list(getattr(model, "classes_", [0, 1]))
        # binary 0 normal 1 attack OR multi-class
        if set(map(str, classes)) <= {"0", "1", 0, 1} or all(
            str(c) in ("0", "1", "normal", "attack") for c in classes
        ):
            # find attack class index
            attack_idx = 1
            for i, c in enumerate(classes):
                if str(c) in ("1", "attack"):
                    attack_idx = i
            p_att = float(proba[attack_idx])
            label = "attack" if p_att >= 0.5 else "normal"
            family = "attack" if label == "attack" else "normal"
            # multi family model secondary?
            fam_model = try_load("nids_family")
            if fam_model is not None and label == "attack":
                try:
                    family = str(fam_model.predict(X)[0])
                except Exception:
                    pass
            return {
                "label": label,
                "score": round(p_att * 100, 1),
                "family": family,
                "proba": {str(c): round(float(p), 4) for c, p in zip(classes, proba)},
                "method": meta.get("algorithm", "random_forest"),
                "ml_available": True,
            }
        # multi-class from the start
        pred = model.predict(X)[0]
        idx = list(classes).index(pred)
        p = float(proba[idx])
        label = "normal" if str(pred) == "normal" else "attack"
        return {
            "label": label,
            "score": round(p * 100, 1) if label == "attack" else round((1 - p) * 100, 1),
            "family": str(pred),
            "proba": {str(c): round(float(pr), 4) for c, pr in zip(classes, proba)},
            "method": meta.get("algorithm", "random_forest"),
            "ml_available": True,
        }
    except Exception as e:
        return {"label": "error", "score": 0, "error": str(e), "ml_available": True}


def predict_batch(records: list[dict]) -> dict[str, Any]:
    results = [predict_record(r) for r in records]
    attacks = sum(1 for r in results if r.get("label") == "attack")
    return {
        "count": len(results),
        "attacks": attacks,
        "normals": len(results) - attacks,
        "results": results,
    }


def demo_records() -> list[dict]:
    """Sample records for UI demos."""
    return [
        {
            "name": "HTTP normal",
            "duration": 0,
            "protocol_type": "tcp",
            "service": "http",
            "flag": "SF",
            "src_bytes": 250,
            "dst_bytes": 1500,
            "count": 2,
            "srv_count": 2,
            "serror_rate": 0,
            "same_srv_rate": 1,
            "dst_host_count": 10,
            "dst_host_srv_count": 10,
            "dst_host_same_srv_rate": 1,
            "dst_host_serror_rate": 0,
            "logged_in": 1,
        },
        {
            "name": "SYN flood / Neptune-like",
            "duration": 0,
            "protocol_type": "tcp",
            "service": "private",
            "flag": "S0",
            "src_bytes": 0,
            "dst_bytes": 0,
            "count": 400,
            "srv_count": 400,
            "serror_rate": 1.0,
            "srv_serror_rate": 1.0,
            "same_srv_rate": 1,
            "dst_host_count": 255,
            "dst_host_srv_count": 255,
            "dst_host_serror_rate": 1.0,
            "dst_host_same_srv_rate": 1,
            "logged_in": 0,
        },
        {
            "name": "Port sweep-like",
            "duration": 0,
            "protocol_type": "tcp",
            "service": "private",
            "flag": "REJ",
            "src_bytes": 0,
            "dst_bytes": 0,
            "count": 1,
            "srv_count": 1,
            "rerror_rate": 1,
            "diff_srv_rate": 1,
            "dst_host_count": 255,
            "dst_host_diff_srv_rate": 1,
            "dst_host_same_src_port_rate": 1,
            "logged_in": 0,
        },
    ]
