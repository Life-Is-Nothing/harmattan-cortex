"""Configuration HARMATTAN Cortex v2."""
from __future__ import annotations

import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("CORTEX_DATA", BASE_DIR / "data"))
MODELS_DIR = Path(os.environ.get("CORTEX_MODELS", BASE_DIR / "models"))
REPORTS_DIR = Path(os.environ.get("CORTEX_REPORTS", BASE_DIR / "reports"))
SAMPLES_DIR = DATA_DIR / "samples"
DB_PATH = Path(os.environ.get("CORTEX_DB", DATA_DIR / "cortex.db"))

HOST = os.environ.get("CORTEX_HOST", "127.0.0.1")
PORT = int(os.environ.get("CORTEX_PORT", "8100"))
SECRET_KEY = os.environ.get("CORTEX_SECRET", secrets.token_hex(16))
VERSION = "2.2.0"
APP_NAME = "HARMATTAN Cortex"

# Auth: empty = open local; set CORTEX_TOKEN to require X-Cortex-Token
API_TOKEN = os.environ.get("CORTEX_TOKEN", "").strip()
AUTO_TOKEN = os.environ.get("CORTEX_AUTO_TOKEN", "1") in ("1", "true", "True")

SAHEL_URL = os.environ.get("SAHEL_URL", "http://127.0.0.1:8099")
HARMATTAN_URL = os.environ.get("HARMATTAN_URL", "http://127.0.0.1:8088")
HUB_URL = os.environ.get("HARMATTAN_HUB_URL", "http://127.0.0.1:8077")

KDD_PATH = Path(
    os.environ.get("CORTEX_KDD", str(Path.home() / "KDDTrain+_20Percent.txt"))
)

# Optional local LLM (Ollama)
OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434")
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "llama3.2")

for d in (DATA_DIR, MODELS_DIR, REPORTS_DIR, SAMPLES_DIR):
    d.mkdir(parents=True, exist_ok=True)
