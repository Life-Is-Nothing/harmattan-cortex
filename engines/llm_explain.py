"""Optional local LLM explanation via Ollama (best-effort)."""
from __future__ import annotations

import json
import urllib.request
from typing import Any

from core.config import OLLAMA_MODEL, OLLAMA_URL


def available() -> bool:
    try:
        with urllib.request.urlopen(OLLAMA_URL.rstrip("/") + "/api/tags", timeout=1.5) as r:
            return r.status == 200
    except Exception:
        return False


def explain_incident(summary: str, context: dict | None = None) -> dict[str, Any]:
    if not available():
        return {
            "ok": False,
            "available": False,
            "message": "Ollama non disponible — explication heuristique uniquement",
            "text": _fallback(summary, context),
        }
    prompt = (
        "Tu es un analyste SOC francophone. En 5-8 phrases, explique l'incident, "
        "risques MITRE, et 3 actions prioritaires. Pas de blabla.\n\n"
        f"Résumé: {summary}\n"
        f"Contexte JSON: {json.dumps(context or {}, ensure_ascii=False)[:2000]}"
    )
    body = json.dumps(
        {"model": OLLAMA_MODEL, "prompt": prompt, "stream": False}
    ).encode()
    try:
        req = urllib.request.Request(
            OLLAMA_URL.rstrip("/") + "/api/generate",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=60) as resp:
            data = json.loads(resp.read().decode())
        text = data.get("response") or ""
        return {"ok": True, "available": True, "model": OLLAMA_MODEL, "text": text.strip()}
    except Exception as e:
        return {
            "ok": False,
            "available": True,
            "message": str(e),
            "text": _fallback(summary, context),
        }


def _fallback(summary: str, context: dict | None) -> str:
    return (
        f"Analyse heuristique (sans LLM): {summary}. "
        "Priorités: 1) contenir la source 2) collecter IoCs 3) vérifier latéralisation. "
        f"Contexte clés: {list((context or {}).keys())[:8]}"
    )
