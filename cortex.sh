#!/usr/bin/env bash
# HARMATTAN Cortex v2 launcher
set -euo pipefail
cd "$(dirname "$0")"

if [[ ! -d venv ]]; then
  echo "[*] Creating venv…"
  python3 -m venv venv
  ./venv/bin/pip install -U pip -q
  ./venv/bin/pip install -r requirements.txt
fi

# train models if missing any core model
if [[ ! -f models/phishing.joblib || ! -f models/email_phishing.joblib ]]; then
  echo "[*] Training models…"
  ./venv/bin/python train/train_all.py
fi

export CORTEX_HOST="${CORTEX_HOST:-127.0.0.1}"
export CORTEX_PORT="${CORTEX_PORT:-8100}"

echo "[*] HARMATTAN Cortex v2 → http://${CORTEX_HOST}:${CORTEX_PORT}"
exec ./venv/bin/python app.py
