"""Load / save sklearn models + metadata."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Optional

import joblib

from core.config import MODELS_DIR


def model_path(name: str) -> Path:
    return MODELS_DIR / f"{name}.joblib"


def meta_path(name: str) -> Path:
    return MODELS_DIR / f"{name}.meta.json"


def save_model(name: str, obj: Any, meta: dict | None = None) -> Path:
    path = model_path(name)
    joblib.dump(obj, path)
    if meta is not None:
        meta_path(name).write_text(json.dumps(meta, indent=2, default=str), encoding="utf-8")
    return path


def load_model(name: str) -> Any:
    path = model_path(name)
    if not path.exists():
        raise FileNotFoundError(f"Modèle manquant: {path}. Lance: python train/train_all.py")
    return joblib.load(path)


def load_meta(name: str) -> dict:
    p = meta_path(name)
    if not p.exists():
        return {}
    return json.loads(p.read_text(encoding="utf-8"))


def model_status() -> dict[str, dict]:
    names = ("phishing", "nids", "log_anomaly", "malware")
    out = {}
    for n in names:
        p = model_path(n)
        out[n] = {
            "ready": p.exists(),
            "path": str(p) if p.exists() else None,
            "meta": load_meta(n) if p.exists() else {},
        }
    return out


def try_load(name: str) -> Optional[Any]:
    try:
        return load_model(name)
    except FileNotFoundError:
        return None
