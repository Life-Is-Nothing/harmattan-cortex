"""
Phishing URL / email subject classifier.
Features lexical + structural (no network lookup required for inference).
"""
from __future__ import annotations

import math
import re
from typing import Any
from urllib.parse import urlparse

from core.model_store import try_load

# Suspicious TLDs / keywords (defensive heuristics, not exhaustive)
SUSPICIOUS_TLDS = {
    "zip", "mov", "tk", "ml", "ga", "cf", "gq", "xyz", "top", "work", "click", "link",
}
BRAND_WORDS = {
    "paypal", "apple", "microsoft", "google", "amazon", "facebook", "instagram",
    "netflix", "orange", "banque", "bank", "wallet", "crypto", "metamask", "dhl",
    "ups", "fedex", "outlook", "office365", "login", "secure", "verify", "update",
}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly"}


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    from collections import Counter

    c = Counter(s)
    n = len(s)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def extract_features(url: str, subject: str = "") -> dict[str, float]:
    url = (url or "").strip()
    subject = (subject or "").strip()
    raw = url if "://" in url else ("http://" + url if url else "")
    try:
        p = urlparse(raw)
    except Exception:
        p = urlparse("")

    host = (p.hostname or "").lower()
    path = p.path or ""
    query = p.query or ""
    full = (url + " " + subject).lower()

    digits = sum(c.isdigit() for c in host)
    letters = sum(c.isalpha() for c in host) or 1
    entropy = _entropy(host) if host else 0.0
    tld = host.rsplit(".", 1)[-1] if "." in host else ""

    brand_in_host = sum(1 for b in BRAND_WORDS if b in host)
    brand_in_path = sum(1 for b in BRAND_WORDS if b in path.lower())
    brand_mismatch = 1.0 if brand_in_path and not brand_in_host else 0.0

    feats = {
        "url_len": float(len(url)),
        "host_len": float(len(host)),
        "path_len": float(len(path)),
        "query_len": float(len(query)),
        "num_dots": float(host.count(".")),
        "num_hyphen": float(host.count("-")),
        "num_at": float(url.count("@")),
        "num_slash": float(url.count("/")),
        "has_ip": 1.0 if re.search(r"\d+\.\d+\.\d+\.\d+", host) else 0.0,
        "has_https": 1.0 if raw.lower().startswith("https") else 0.0,
        "has_http": 1.0 if raw.lower().startswith("http://") else 0.0,
        "digit_ratio": digits / max(1, len(host)),
        "entropy": entropy,
        "suspicious_tld": 1.0 if tld in SUSPICIOUS_TLDS else 0.0,
        "is_shortener": 1.0 if host in SHORTENERS else 0.0,
        "brand_in_host": float(brand_in_host),
        "brand_in_path": float(brand_in_path),
        "brand_mismatch": brand_mismatch,
        "has_login_kw": 1.0 if re.search(r"login|signin|verify|secure|account|update|password", full) else 0.0,
        "has_urgent_kw": 1.0 if re.search(r"urgent|immédiat|suspendu|expired|click|confirm", full) else 0.0,
        "subject_len": float(len(subject)),
        "subject_excl": float(subject.count("!")),
        "pct_encoding": float(url.count("%")),
        "double_slash_path": 1.0 if "//" in path else 0.0,
    }
    return feats


FEATURE_ORDER = list(extract_features("https://example.com", "").keys())


def vectorize(url: str, subject: str = "") -> list[float]:
    f = extract_features(url, subject)
    return [f[k] for k in FEATURE_ORDER]


def heuristic_score(url: str, subject: str = "") -> dict[str, Any]:
    f = extract_features(url, subject)
    score = 0.0
    reasons = []
    if f["has_ip"]:
        score += 25
        reasons.append("IP dans le hostname")
    if f["suspicious_tld"]:
        score += 15
        reasons.append("TLD suspect")
    if f["is_shortener"]:
        score += 12
        reasons.append("URL shortener")
    if f["brand_mismatch"]:
        score += 22
        reasons.append("marque dans le chemin mais pas le domaine")
    if f["has_login_kw"]:
        score += 10
        reasons.append("mots-clés login/verify")
    if f["has_urgent_kw"]:
        score += 10
        reasons.append("urgence / pression")
    if f["num_at"] > 0:
        score += 18
        reasons.append("caractère @ dans l'URL")
    if f["entropy"] > 3.5:
        score += 8
        reasons.append("hostname haute entropie")
    if f["has_http"] and not f["has_https"]:
        score += 5
        reasons.append("HTTP non chiffré")
    if f["url_len"] > 80:
        score += 6
        reasons.append("URL très longue")
    score = min(100.0, score)
    label = "phishing" if score >= 45 else ("suspect" if score >= 25 else "legit")
    return {
        "score": round(score, 1),
        "label": label,
        "reasons": reasons,
        "features": f,
        "method": "heuristic",
    }


def predict(url: str, subject: str = "", explain: bool = True) -> dict[str, Any]:
    heur = heuristic_score(url, subject)
    model = try_load("phishing")
    vec = vectorize(url, subject)
    if model is None:
        out = {**heur, "ml_available": False, "vector": vec}
        if explain:
            from engines.explain import explain_vector

            out["explanation"] = explain_vector("phishing", FEATURE_ORDER, vec)
        return out

    import numpy as np

    X = np.array([vec])
    try:
        proba = float(model.predict_proba(X)[0][1])
        pred = int(model.predict(X)[0])
    except Exception:
        return {**heur, "ml_available": True, "ml_error": "prediction_failed"}

    # blend ML + heuristic
    blend = 0.65 * (proba * 100) + 0.35 * heur["score"]
    if pred == 1 and blend < 40:
        blend = max(blend, 55)
    label = "phishing" if blend >= 50 else ("suspect" if blend >= 30 else "legit")
    out = {
        "score": round(blend, 1),
        "label": label,
        "ml_proba": round(proba, 4),
        "ml_pred": pred,
        "reasons": heur["reasons"],
        "features": heur["features"],
        "method": "random_forest+heuristic",
        "ml_available": True,
        "vector": vec,
    }
    if explain:
        from engines.explain import explain_vector

        out["explanation"] = explain_vector("phishing", FEATURE_ORDER, vec)
    return out
