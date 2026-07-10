#!/usr/bin/env python3
"""
HARMATTAN Cortex v2 — IA cybersécurité
Phishing · Email · NIDS · PCAP flows · Logs · Malware · Beaconing · SOC · Sahel bridge
"""
from __future__ import annotations

import json
import secrets
import threading
from datetime import datetime
from functools import wraps
from pathlib import Path

from flask import Flask, Response, g, jsonify, render_template, request

from core import db
from core.config import (
    API_TOKEN,
    APP_NAME,
    AUTO_TOKEN,
    HARMATTAN_URL,
    HOST,
    PORT,
    REPORTS_DIR,
    SAHEL_URL,
    SECRET_KEY,
    VERSION,
)
from core.model_store import model_status
from engines import (
    beaconing,
    case_export,
    email_phishing,
    explain,
    llm_explain,
    log_anomaly,
    malware,
    nids,
    pcap_flow,
    phishing,
    sahel_bridge,
    soc_assistant,
)

app = Flask(__name__)
app.config["SECRET_KEY"] = SECRET_KEY
app.config["JSON_SORT_KEYS"] = False

db.init_db()

_RUNTIME_TOKEN = API_TOKEN
if not _RUNTIME_TOKEN and AUTO_TOKEN:
    _RUNTIME_TOKEN = secrets.token_urlsafe(18)


def _actor() -> str:
    return getattr(g, "actor", None) or "api"


def require_token(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not _RUNTIME_TOKEN:
            return fn(*args, **kwargs)
        tok = (
            request.headers.get("X-Cortex-Token")
            or request.args.get("token")
            or request.cookies.get("cortex_token")
        )
        if tok != _RUNTIME_TOKEN:
            return jsonify({"ok": False, "error": "unauthorized"}), 401
        g.actor = "token"
        return fn(*args, **kwargs)

    return wrapper


@app.before_request
def _gate():
    if request.path == "/" or request.path.startswith("/static"):
        return None
    if request.path == "/api/health":
        return None
    if not _RUNTIME_TOKEN:
        return None
    if not request.path.startswith("/api"):
        return None
    tok = (
        request.headers.get("X-Cortex-Token")
        or request.args.get("token")
        or request.cookies.get("cortex_token")
    )
    if tok != _RUNTIME_TOKEN:
        return jsonify({"ok": False, "error": "unauthorized", "message": "Token Cortex requis"}), 401
    g.actor = "token"
    return None


@app.after_request
def _headers(resp):
    resp.headers["X-Cortex-Version"] = VERSION
    if _RUNTIME_TOKEN and request.path == "/":
        resp.set_cookie("cortex_token", _RUNTIME_TOKEN, httponly=True, samesite="Strict", max_age=86400 * 7)
    return resp


def _save(kind: str, summary: str, result: dict) -> int:
    label = result.get("label") or result.get("incident_type") or ""
    score = result.get("score")
    if score is None and result.get("anomaly_count") is not None:
        score = float(result.get("anomaly_count") or 0)
    aid = db.save_analysis(kind, summary, str(label), score if isinstance(score, (int, float)) else None, result)
    db.audit(_actor(), f"analyze:{kind}", summary[:200])
    return aid


@app.route("/")
def index():
    return render_template(
        "index.html",
        version=VERSION,
        app_name=APP_NAME,
        models=model_status(),
        token=_RUNTIME_TOKEN or "",
        sahel_url=SAHEL_URL,
        harmattan_url=HARMATTAN_URL,
        stats=db.stats(),
        ollama=llm_explain.available(),
    )


@app.route("/api/health")
def health():
    return jsonify(
        {
            "ok": True,
            "app": APP_NAME,
            "version": VERSION,
            "time": datetime.now().isoformat(timespec="seconds"),
            "models": model_status(),
            "auth_enabled": bool(_RUNTIME_TOKEN),
            "stats": db.stats(),
            "ollama": llm_explain.available(),
            "bridges": {"sahel": SAHEL_URL, "harmattan": HARMATTAN_URL},
        }
    )


@app.route("/api/models")
def api_models():
    return jsonify(model_status())


@app.route("/api/history")
def api_history():
    kind = request.args.get("kind")
    return jsonify({"ok": True, "items": db.list_analyses(kind=kind, limit=int(request.args.get("limit") or 50))})


@app.route("/api/history/<int:aid>")
def api_history_one(aid: int):
    row = db.get_analysis(aid)
    if not row:
        return jsonify({"ok": False, "error": "not_found"}), 404
    return jsonify({"ok": True, **row})


@app.route("/api/audit")
def api_audit():
    return jsonify({"ok": True, "items": db.list_audit(int(request.args.get("limit") or 50))})


@app.route("/api/feedback", methods=["POST"])
def api_feedback():
    data = request.get_json(force=True, silent=True) or {}
    kind = data.get("kind") or "unknown"
    correct = bool(data.get("correct", True))
    db.add_feedback(kind, data.get("analysis_id"), correct, data.get("note") or "")
    # append to active-learning dataset for retrain
    try:
        from core.config import DATA_DIR

        line = {
            "ts": datetime.now().isoformat(timespec="seconds"),
            "kind": kind,
            "correct": correct,
            "label": data.get("label"),
            "url": data.get("url"),
            "note": data.get("note"),
            "analysis_id": data.get("analysis_id"),
            "features": data.get("features"),
        }
        path = DATA_DIR / "feedback.jsonl"
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(line, ensure_ascii=False) + "\n")
    except Exception:
        pass
    db.audit(_actor(), "feedback", json.dumps(data)[:200])
    return jsonify({"ok": True, "message": "Feedback enregistré (active learning dataset)"})


@app.route("/api/phishing", methods=["POST"])
def api_phishing():
    data = request.get_json(force=True, silent=True) or {}
    url = data.get("url") or ""
    subject = data.get("subject") or ""
    if not url and not subject:
        return jsonify({"ok": False, "error": "url_or_subject_required"}), 400
    result = phishing.predict(url, subject, explain=True)
    result["ok"] = True
    result["analysis_id"] = _save("phishing", url or subject, result)
    if data.get("push_sahel") and result.get("label") in ("phishing", "suspect"):
        push = sahel_bridge.push_alert(
            title=f"Phishing Cortex: {result['label']}",
            severity=sahel_bridge.severity_from_score(result["score"], result["label"]),
            src=url[:80],
            detail=f"score={result['score']} reasons={result.get('reasons')}",
            sahel_url=data.get("sahel_url"),
        )
        result["sahel"] = push
        if push.get("ok"):
            db.mark_pushed(result["analysis_id"])
    return jsonify(result)


@app.route("/api/phishing/batch", methods=["POST"])
def api_phishing_batch():
    data = request.get_json(force=True, silent=True) or {}
    urls = data.get("urls") or []
    if isinstance(urls, str):
        urls = [u.strip() for u in urls.splitlines() if u.strip()]
    urls = urls[:500]
    results = []
    for u in urls:
        r = phishing.predict(u, explain=False)
        r["url"] = u
        results.append(r)
    aid = _save(
        "phishing_batch",
        f"{len(urls)} urls",
        {"count": len(results), "phishing": sum(1 for r in results if r["label"] == "phishing")},
    )
    return jsonify(
        {
            "ok": True,
            "analysis_id": aid,
            "count": len(results),
            "phishing": sum(1 for r in results if r["label"] == "phishing"),
            "suspect": sum(1 for r in results if r["label"] == "suspect"),
            "legit": sum(1 for r in results if r["label"] == "legit"),
            "results": results,
        }
    )


@app.route("/api/email", methods=["POST"])
def api_email():
    data = request.get_json(force=True, silent=True) or {}
    raw = data.get("raw") or data.get("email") or data.get("text") or ""
    if not raw:
        return jsonify({"ok": False, "error": "email_required"}), 400
    result = email_phishing.analyze(raw)
    result["analysis_id"] = _save("email", (result.get("parsed") or {}).get("subject") or "email", result)
    if data.get("push_sahel") and result.get("label") in ("phishing", "suspect"):
        result["sahel"] = sahel_bridge.push_alert(
            title=f"Email phishing: {result['label']}",
            severity=sahel_bridge.severity_from_score(result["score"], result["label"]),
            src=(result.get("parsed") or {}).get("from") or "email",
            detail=str(result.get("reasons")),
        )
    # explain
    try:
        from engines import email_phishing as ep

        result["explanation"] = explain.explain_vector(
            "email_phishing", ep.FEATURE_NAMES, ep.vectorize(ep.parse_email(raw))
        )
    except Exception:
        pass
    return jsonify(result)


@app.route("/api/nids", methods=["POST"])
def api_nids():
    data = request.get_json(force=True, silent=True) or {}
    if "records" in data:
        out = nids.predict_batch(data["records"][:500])
        out["ok"] = True
        out["analysis_id"] = _save("nids_batch", f"{out.get('count')} records", out)
        return jsonify(out)
    record = data.get("record") or data
    record = {k: v for k, v in record.items() if k not in ("name", "ok")}
    result = nids.predict_record(record)
    result["ok"] = True
    result["analysis_id"] = _save("nids", str(record.get("service") or "flow"), result)
    return jsonify(result)


@app.route("/api/nids/demo")
def api_nids_demo():
    recs = nids.demo_records()
    out = []
    for r in recs:
        name = r.get("name")
        pred = nids.predict_record(r)
        pred["name"] = name
        out.append(pred)
    return jsonify({"ok": True, "demos": out})


@app.route("/api/nids/pcap-flows", methods=["POST"])
def api_nids_pcap_flows():
    data = request.get_json(force=True, silent=True) or {}
    packets = data.get("packets") or []
    if not packets:
        return jsonify({"ok": False, "error": "packets_required"}), 400
    result = pcap_flow.analyze_packets(packets[:5000])
    result["analysis_id"] = _save("nids_pcap", f"{len(packets)} packets", result)
    return jsonify(result)


@app.route("/api/logs", methods=["POST"])
def api_logs():
    data = request.get_json(force=True, silent=True) or {}
    text = data.get("text") or data.get("logs") or ""
    if not text:
        return jsonify({"ok": False, "error": "text_required"}), 400
    result = log_anomaly.analyze_logs(text)
    result["analysis_id"] = _save("logs", f"{result.get('lines')} lines", result)
    if data.get("push_sahel") and result.get("alert_count"):
        top = (result.get("alerts") or [{}])[0]
        result["sahel"] = sahel_bridge.push_alert(
            title=f"Log anomaly: {top.get('ip')}",
            severity=sahel_bridge.severity_from_score(top.get("anomaly_score") or 50, "anomaly"),
            src=top.get("ip") or "logs",
            detail=str(top.get("reasons")),
        )
    return jsonify(result)


@app.route("/api/logs/sample")
def api_logs_sample():
    return jsonify({"ok": True, "text": log_anomaly.SAMPLE_LOG})


@app.route("/api/malware", methods=["POST"])
def api_malware():
    if request.files.get("file"):
        f = request.files["file"]
        content = f.read()
        filename = f.filename or "upload.bin"
    else:
        data = request.get_json(force=True, silent=True) or {}
        content = data.get("content") or data.get("text") or ""
        filename = data.get("filename") or "snippet.txt"
    if not content:
        return jsonify({"ok": False, "error": "content_required"}), 400
    if isinstance(content, (bytes, bytearray)) and len(content) > 2_000_000:
        return jsonify({"ok": False, "error": "file_too_large"}), 400
    result = malware.analyze(content, filename)
    result["ok"] = True
    result["analysis_id"] = _save("malware", filename, result)
    try:
        from engines import malware as mw

        result["explanation"] = explain.explain_vector(
            "malware", mw.FEATURE_KEYS, mw.vectorize(content, filename)
        )
    except Exception:
        pass
    data = request.get_json(force=True, silent=True) or {}
    if data.get("push_sahel") and result.get("label") in ("malicious", "suspicious"):
        result["sahel"] = sahel_bridge.push_alert(
            title=f"Malware triage: {result['label']}",
            severity=sahel_bridge.severity_from_score(result["score"], result["label"]),
            src=filename,
            detail=str(result.get("reasons")),
        )
    return jsonify(result)


@app.route("/api/beaconing", methods=["POST"])
def api_beaconing():
    data = request.get_json(force=True, silent=True) or {}
    events = data.get("events") or []
    if data.get("demo"):
        events = beaconing.demo_events()
    if not events:
        return jsonify({"ok": False, "error": "events_required"}), 400
    result = beaconing.analyze_events(events, min_points=int(data.get("min_points") or 5))
    result["analysis_id"] = _save("beaconing", f"{len(events)} events", result)
    return jsonify(result)


@app.route("/api/soc", methods=["POST"])
def api_soc():
    data = request.get_json(force=True, silent=True) or {}
    query = data.get("query") or data.get("text") or ""
    context = data.get("context") or {}
    if not query:
        return jsonify({"ok": False, "error": "query_required"}), 400
    result = soc_assistant.assist(query, context)
    result["ok"] = True
    if data.get("llm"):
        result["llm"] = llm_explain.explain_incident(query, {**context, **result})
    result["analysis_id"] = _save("soc", query[:120], result)
    return jsonify(result)


@app.route("/api/pipeline", methods=["POST"])
def api_pipeline():
    data = request.get_json(force=True, silent=True) or {}
    out: dict = {"ok": True, "time": datetime.now().isoformat(timespec="seconds"), "version": VERSION}
    if data.get("url"):
        out["phishing"] = phishing.predict(data["url"], data.get("subject") or "")
    if data.get("email") or data.get("raw_email"):
        out["email"] = email_phishing.analyze(data.get("email") or data.get("raw_email") or "")
    if data.get("logs"):
        out["logs"] = log_anomaly.analyze_logs(data["logs"])
    if data.get("content"):
        out["malware"] = malware.analyze(data["content"], data.get("filename") or "snippet")
    if data.get("nids_record"):
        out["nids"] = nids.predict_record(data["nids_record"])
    if data.get("packets"):
        out["nids_pcap"] = pcap_flow.analyze_packets(data["packets"])
    if data.get("events") or data.get("beacon_demo"):
        ev = data.get("events") or beaconing.demo_events()
        out["beaconing"] = beaconing.analyze_events(ev)

    bits = []
    ctx = {}
    if "phishing" in out:
        bits.append(f"URL → {out['phishing']['label']} ({out['phishing']['score']})")
        ctx["phishing_label"] = out["phishing"]["label"]
    if "email" in out:
        bits.append(f"email → {out['email']['label']}")
        ctx["phishing_label"] = out["email"]["label"]
    if "logs" in out and out["logs"].get("alerts"):
        bits.append(f"{out['logs']['alert_count']} alerte(s) logs")
        ctx["log_alert"] = True
    if "malware" in out:
        bits.append(f"fichier → {out['malware']['label']}")
        ctx["malware_label"] = out["malware"]["label"]
    if "nids" in out:
        bits.append(f"trafic → {out['nids']['label']}")
        ctx["nids_family"] = out["nids"].get("family")
    if "beaconing" in out and out["beaconing"].get("beacon_count"):
        bits.append(f"{out['beaconing']['beacon_count']} beacon(s)")
        ctx["c2"] = True
    query = data.get("query") or " ; ".join(bits) or "investigation"
    out["soc"] = soc_assistant.assist(query, ctx)
    if data.get("llm"):
        out["llm"] = llm_explain.explain_incident(query, out)
    case = case_export.build_case(out, version=VERSION)
    out["case"] = {k: case[k] for k in ("id", "title", "severity", "mitre", "iocs", "findings") if k in case}
    out["analysis_id"] = _save("pipeline", query[:120], {"case_id": case["id"], "findings": case["findings"]})

    if data.get("push_sahel"):
        out["sahel"] = sahel_bridge.push_alert(
            title=case.get("title") or "Cortex pipeline",
            severity=case.get("severity") if case.get("severity") in ("critique", "élevée", "moyenne") else sahel_bridge.severity_from_score(50, case.get("severity") or ""),
            src="cortex-pipeline",
            detail=json.dumps(case.get("iocs"), ensure_ascii=False)[:500],
        )
    return jsonify(out)


@app.route("/api/export/case", methods=["POST"])
def api_export_case():
    data = request.get_json(force=True, silent=True) or {}
    case = case_export.build_case(data.get("pipeline") or data, version=VERSION)
    fmt = (data.get("format") or "json").lower()
    if fmt == "pdf":
        pdf = case_export.build_pdf_case(case)
        name = f"cortex_case_{case['id'][:8]}.pdf"
        path = REPORTS_DIR / name
        path.write_bytes(pdf)
        db.audit(_actor(), "export_case_pdf", name)
        return Response(
            pdf,
            mimetype="application/pdf",
            headers={"Content-Disposition": f"attachment; filename={name}"},
        )
    if fmt == "stix":
        bundle = case_export.build_stix_lite(case)
        body = json.dumps(bundle, indent=2, ensure_ascii=False)
        name = f"cortex_stix_{case['id'][:8]}.json"
    else:
        body = json.dumps(case, indent=2, ensure_ascii=False, default=str)
        name = f"cortex_case_{case['id'][:8]}.json"
    path = REPORTS_DIR / name
    path.write_text(body, encoding="utf-8")
    db.audit(_actor(), "export_case", name)
    return Response(
        body,
        mimetype="application/json",
        headers={"Content-Disposition": f"attachment; filename={name}"},
    )


@app.route("/api/sahel/push", methods=["POST"])
def api_sahel_push():
    data = request.get_json(force=True, silent=True) or {}
    r = sahel_bridge.push_alert(
        title=data.get("title") or "Cortex alert",
        severity=data.get("severity") or "moyenne",
        src=data.get("src") or "cortex",
        dst=data.get("dst") or "",
        detail=data.get("detail") or "",
        module=data.get("module") or "cortex",
        sahel_url=data.get("url"),
    )
    db.audit(_actor(), "sahel_push", json.dumps(r)[:200])
    return jsonify(r)


@app.route("/api/retrain", methods=["POST"])
def api_retrain():
    """Lance train_all en arrière-plan."""
    data = request.get_json(force=True, silent=True) or {}

    def _job():
        import subprocess
        import sys

        train = Path(__file__).resolve().parent / "train" / "train_all.py"
        subprocess.run([sys.executable, str(train)], cwd=str(Path(__file__).resolve().parent), check=False)
        db.audit("system", "retrain_done", "train_all finished")

    if data.get("sync"):
        _job()
        return jsonify({"ok": True, "message": "Retrain terminé", "models": model_status()})
    threading.Thread(target=_job, name="cortex-retrain", daemon=True).start()
    db.audit(_actor(), "retrain_start", "async")
    return jsonify({"ok": True, "message": "Retrain lancé en arrière-plan"})


@app.route("/api/explain", methods=["POST"])
def api_explain():
    data = request.get_json(force=True, silent=True) or {}
    model = data.get("model") or "phishing"
    names = data.get("feature_names") or []
    vector = data.get("vector") or []
    if not names or not vector:
        return jsonify({"ok": False, "error": "feature_names and vector required"}), 400
    return jsonify({"ok": True, **explain.explain_vector(model, names, vector)})


@app.route("/api/llm", methods=["POST"])
def api_llm():
    data = request.get_json(force=True, silent=True) or {}
    return jsonify(llm_explain.explain_incident(data.get("summary") or "", data.get("context")))


@app.route("/api/integrations")
def api_integrations():
    return jsonify(
        {
            "sahel": SAHEL_URL,
            "harmattan": HARMATTAN_URL,
            "ollama": llm_explain.available(),
            "auth_enabled": bool(_RUNTIME_TOKEN),
        }
    )


if __name__ == "__main__":
    print(f"  {APP_NAME} v{VERSION}")
    print(f"  http://{HOST}:{PORT}")
    if _RUNTIME_TOKEN:
        print(f"  Token: {_RUNTIME_TOKEN[:8]}… (header X-Cortex-Token)")
    print(f"  Models: {json.dumps(model_status(), indent=2, default=str)[:400]}")
    app.run(host=HOST, port=PORT, debug=False, threaded=True)
