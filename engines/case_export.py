"""Export case JSON / STIX-lite from pipeline results."""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Any


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def build_case(pipeline: dict, version: str = "2.0.0") -> dict[str, Any]:
    now = _now()
    case_id = str(uuid.uuid4())
    iocs = {"urls": [], "ips": [], "hashes": [], "domains": []}
    findings = []

    if pipeline.get("phishing"):
        p = pipeline["phishing"]
        findings.append({"engine": "phishing", "label": p.get("label"), "score": p.get("score")})
        if p.get("label") in ("phishing", "suspect"):
            # url from pipeline input stored separately
            pass
    if pipeline.get("malware"):
        m = pipeline["malware"]
        findings.append({"engine": "malware", "label": m.get("label"), "score": m.get("score")})
    if pipeline.get("logs"):
        findings.append(
            {
                "engine": "logs",
                "alerts": pipeline["logs"].get("alert_count"),
                "method": pipeline["logs"].get("method"),
            }
        )
        for ip in (pipeline["logs"].get("alerts") or [])[:20]:
            if ip.get("ip"):
                iocs["ips"].append(ip["ip"])
    if pipeline.get("email"):
        e = pipeline["email"]
        findings.append({"engine": "email", "label": e.get("label"), "score": e.get("score")})
        for u in (e.get("parsed") or {}).get("urls") or []:
            iocs["urls"].append(u)
    if pipeline.get("beaconing"):
        for b in (pipeline["beaconing"].get("beacons") or [])[:20]:
            iocs["ips"].extend([b.get("src"), b.get("dst")])
            findings.append({"engine": "beaconing", "score": b.get("score"), "dst": b.get("dst")})
    if pipeline.get("nids_pcap"):
        findings.append(
            {
                "engine": "nids_pcap",
                "attacks": pipeline["nids_pcap"].get("attacks"),
                "flows": pipeline["nids_pcap"].get("flow_count"),
            }
        )

    # dedupe iocs
    for k in iocs:
        iocs[k] = sorted({x for x in iocs[k] if x})[:50]

    soc = pipeline.get("soc") or {}
    return {
        "type": "harmattan-cortex-case",
        "id": case_id,
        "created": now,
        "version": version,
        "severity": soc.get("severity") or "medium",
        "title": soc.get("title") or "Cortex investigation",
        "mitre": soc.get("mitre") or [],
        "playbook": soc.get("playbook") or [],
        "findings": findings,
        "iocs": iocs,
        "soc": soc,
        "raw": {k: v for k, v in pipeline.items() if k not in ("ok",)},
    }


def build_pdf_case(case: dict) -> bytes:
    """PDF brief client (reportlab)."""
    try:
        from io import BytesIO

        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.lib.units import cm
        from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

        buf = BytesIO()
        doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=2 * cm, rightMargin=2 * cm)
        styles = getSampleStyleSheet()
        story = []
        story.append(Paragraph(f"<b>HARMATTAN Cortex — Case</b>", styles["Title"]))
        story.append(Paragraph(f"ID: {case.get('id')}", styles["Normal"]))
        story.append(Paragraph(f"Date: {case.get('created')}", styles["Normal"]))
        story.append(Paragraph(f"Titre: {case.get('title')}", styles["Heading2"]))
        story.append(Paragraph(f"Sévérité: {case.get('severity')}", styles["Normal"]))
        story.append(Spacer(1, 0.4 * cm))
        story.append(Paragraph("<b>MITRE</b>", styles["Heading3"]))
        story.append(Paragraph(", ".join(case.get("mitre") or []) or "—", styles["Normal"]))
        story.append(Paragraph("<b>Findings</b>", styles["Heading3"]))
        for f in case.get("findings") or []:
            story.append(Paragraph(f"• {f}", styles["Normal"]))
        story.append(Paragraph("<b>IoCs</b>", styles["Heading3"]))
        iocs = case.get("iocs") or {}
        for k, vals in iocs.items():
            if vals:
                story.append(Paragraph(f"<b>{k}</b>: {', '.join(map(str, vals[:30]))}", styles["Normal"]))
        story.append(Paragraph("<b>Playbook</b>", styles["Heading3"]))
        for i, step in enumerate(case.get("playbook") or [], 1):
            story.append(Paragraph(f"{i}. {step}", styles["Normal"]))
        story.append(Spacer(1, 0.5 * cm))
        story.append(Paragraph("<i>Document généré localement — usage autorisé uniquement.</i>", styles["Normal"]))
        doc.build(story)
        return buf.getvalue()
    except Exception as e:
        # fallback minimal PDF-ish text
        text = json.dumps(case, indent=2, ensure_ascii=False, default=str)
        return text.encode("utf-8")


def build_stix_lite(case: dict) -> dict[str, Any]:
    now = case.get("created") or _now()
    objects = [
        {
            "type": "identity",
            "id": "identity--cortex",
            "name": "HARMATTAN Cortex",
            "identity_class": "organization",
            "created": now,
            "modified": now,
            "spec_version": "2.1",
        }
    ]
    for url in (case.get("iocs") or {}).get("urls") or []:
        h = hashlib.sha256(url.encode()).hexdigest()[:24]
        objects.append(
            {
                "type": "indicator",
                "id": f"indicator--{h}",
                "created": now,
                "modified": now,
                "name": f"URL {url[:60]}",
                "pattern": f"[url:value = '{url}']",
                "pattern_type": "stix",
                "valid_from": now,
                "spec_version": "2.1",
            }
        )
    for ip in (case.get("iocs") or {}).get("ips") or []:
        h = hashlib.sha256(ip.encode()).hexdigest()[:24]
        objects.append(
            {
                "type": "indicator",
                "id": f"indicator--{h}",
                "created": now,
                "modified": now,
                "name": f"IP {ip}",
                "pattern": f"[ipv4-addr:value = '{ip}']",
                "pattern_type": "stix",
                "valid_from": now,
                "spec_version": "2.1",
            }
        )
    return {
        "type": "bundle",
        "id": f"bundle--{case.get('id', uuid.uuid4())}",
        "spec_version": "2.1",
        "objects": objects,
    }
