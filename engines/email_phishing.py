"""
Email phishing classifier — headers + body heuristics + optional RF.
"""
from __future__ import annotations

import math
import re
from collections import Counter
from email import message_from_string
from email.policy import default
from typing import Any
from urllib.parse import urlparse

from core.model_store import try_load
from engines import phishing as url_engine


URGENT = re.compile(
    r"urgent|immédiat|suspendu|verify|confirm|password|compte|account|billing|facture|click here|agir maintenant",
    re.I,
)
SUSPICIOUS_FROM = re.compile(r"(paypal|apple|microsoft|google|amazon|banque|orange).{0,20}@", re.I)


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def parse_email(raw: str) -> dict[str, Any]:
    raw = raw or ""
    try:
        msg = message_from_string(raw, policy=default)
    except Exception:
        msg = None
    subject = ""
    from_addr = ""
    reply_to = ""
    body = raw
    urls = []
    if msg:
        subject = str(msg.get("Subject") or "")
        from_addr = str(msg.get("From") or "")
        reply_to = str(msg.get("Reply-To") or "")
        parts = []
        if msg.is_multipart():
            for p in msg.walk():
                ctype = p.get_content_type()
                if ctype in ("text/plain", "text/html"):
                    try:
                        parts.append(p.get_content())
                    except Exception:
                        pass
        else:
            try:
                parts.append(msg.get_content())
            except Exception:
                parts.append(str(msg.get_payload()))
        body = "\n".join(str(x) for x in parts if x)
    urls = re.findall(r"https?://[^\s<>\"']+", body + " " + subject)
    return {
        "subject": subject,
        "from": from_addr,
        "reply_to": reply_to,
        "body": body[:20000],
        "urls": urls[:30],
    }


FEATURE_NAMES = [
    "subject_len",
    "body_len",
    "url_count",
    "urgent_hits",
    "has_html",
    "from_entropy",
    "reply_mismatch",
    "brand_spoof",
    "max_url_score",
    "pct_links",
    "attachment_hint",
    "ip_in_url",
]


def extract_features(parsed: dict) -> dict[str, float]:
    subject = parsed.get("subject") or ""
    body = parsed.get("body") or ""
    from_a = parsed.get("from") or ""
    reply = parsed.get("reply_to") or ""
    urls = parsed.get("urls") or []
    urgent = len(URGENT.findall(subject + " " + body[:2000]))
    max_url = 0.0
    ip_url = 0.0
    for u in urls[:10]:
        pr = url_engine.predict(u)
        max_url = max(max_url, float(pr.get("score") or 0))
        host = urlparse(u).hostname or ""
        if re.match(r"^\d+\.\d+\.\d+\.\d+$", host):
            ip_url = 1.0
    reply_mis = 0.0
    if reply and from_a:
        # different domains
        def dom(s):
            m = re.search(r"@([\w.-]+)", s)
            return (m.group(1) if m else s).lower()

        if dom(reply) != dom(from_a):
            reply_mis = 1.0
    brand = 1.0 if SUSPICIOUS_FROM.search(from_a) and "paypal.com" not in from_a.lower() else 0.0
    # crude brand spoof: brand word in display but free mail domain
    if re.search(r"paypal|apple|microsoft|banque", from_a, re.I) and re.search(
        r"gmail|yahoo|outlook\.com|mail\.ru|yandex", from_a, re.I
    ):
        brand = 1.0
    return {
        "subject_len": float(len(subject)),
        "body_len": float(len(body)),
        "url_count": float(len(urls)),
        "urgent_hits": float(urgent),
        "has_html": 1.0 if "<html" in body.lower() or "<a href" in body.lower() else 0.0,
        "from_entropy": _entropy(from_a),
        "reply_mismatch": reply_mis,
        "brand_spoof": brand,
        "max_url_score": max_url,
        "pct_links": min(1.0, len(urls) / max(1, len(body.split()) / 20)),
        "attachment_hint": 1.0 if re.search(r"content-disposition:\s*attachment|\.exe|\.iso|\.js\b", body, re.I) else 0.0,
        "ip_in_url": ip_url,
    }


def vectorize(parsed: dict) -> list[float]:
    f = extract_features(parsed)
    return [f[k] for k in FEATURE_NAMES]


def analyze(raw_email: str) -> dict[str, Any]:
    parsed = parse_email(raw_email)
    feats = extract_features(parsed)
    score = 0.0
    reasons = []
    if feats["urgent_hits"] >= 2:
        score += 20
        reasons.append("langage d'urgence")
    if feats["url_count"] >= 3:
        score += 12
        reasons.append("plusieurs liens")
    if feats["max_url_score"] >= 50:
        score += min(40, feats["max_url_score"] * 0.4)
        reasons.append(f"URL suspecte (score {feats['max_url_score']:.0f})")
    if feats["reply_mismatch"]:
        score += 18
        reasons.append("Reply-To différent de From")
    if feats["brand_spoof"]:
        score += 25
        reasons.append("usurpation de marque probable")
    if feats["ip_in_url"]:
        score += 15
        reasons.append("lien vers IP littérale")
    if feats["attachment_hint"]:
        score += 12
        reasons.append("pièce jointe / binaire évoqué")

    model = try_load("email_phishing")
    ml = {}
    if model is not None:
        X = [vectorize(parsed)]
        try:
            proba = float(model.predict_proba(X)[0][1])
            score = 0.55 * (proba * 100) + 0.45 * score
            ml = {"ml_proba": round(proba, 4), "method": "rf+heuristic"}
        except Exception as e:
            ml = {"ml_error": str(e)}

    score = min(100.0, score)
    label = "phishing" if score >= 50 else ("suspect" if score >= 28 else "legit")
    # best url detail
    url_details = [url_engine.predict(u) for u in (parsed.get("urls") or [])[:5]]
    return {
        "ok": True,
        "label": label,
        "score": round(score, 1),
        "reasons": reasons,
        "features": feats,
        "parsed": {
            "subject": parsed.get("subject"),
            "from": parsed.get("from"),
            "reply_to": parsed.get("reply_to"),
            "url_count": len(parsed.get("urls") or []),
            "urls": parsed.get("urls") or [],
        },
        "url_details": url_details,
        "ml_available": model is not None,
        **ml,
    }
