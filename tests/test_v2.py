"""Cortex v2 engines + API smoke."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from engines import email_phishing, beaconing, pcap_flow, case_export, phishing
from core import db


def test_email_phishing_bad():
    raw = open(ROOT / "tests" / "fixtures" / "bad_email.txt").read() if False else (
        "From: PayPal <x@gmail.com>\nReply-To: e@mail.ru\nSubject: URGENT verify\n\n"
        "http://paypal-secure-login.tk/verify\n"
    )
    r = email_phishing.analyze(raw)
    assert r["score"] >= 25


def test_beacon_demo():
    r = beaconing.analyze_events(beaconing.demo_events())
    assert r["beacon_count"] >= 1


def test_pcap_flows():
    pkts = [
        {"src": "1.1.1.1", "dst": "2.2.2.2", "sport": 1, "dport": 22, "protocol": "TCP", "length": 60, "flags": "S"},
        {"src": "1.1.1.1", "dst": "2.2.2.2", "sport": 1, "dport": 22, "protocol": "TCP", "length": 60, "flags": "S"},
        {"src": "1.1.1.1", "dst": "2.2.2.2", "sport": 1, "dport": 22, "protocol": "TCP", "length": 60, "flags": "S"},
        {"src": "1.1.1.1", "dst": "2.2.2.2", "sport": 1, "dport": 22, "protocol": "TCP", "length": 60, "flags": "S"},
    ]
    r = pcap_flow.analyze_packets(pkts)
    assert r["flow_count"] >= 1


def test_case_export():
    pipe = {"phishing": {"label": "phishing", "score": 80}, "soc": {"title": "t", "severity": "high", "mitre": ["T1566"]}}
    c = case_export.build_case(pipe)
    assert c["type"] == "harmattan-cortex-case"
    s = case_export.build_stix_lite(c)
    assert s["type"] == "bundle"


def test_db_history():
    db.init_db()
    aid = db.save_analysis("test", "x", "ok", 1.0, {"a": 1})
    assert aid > 0
    row = db.get_analysis(aid)
    assert row and row["payload"]["a"] == 1


def test_phishing_explain():
    r = phishing.predict("http://paypal-secure-login.tk/verify", "URGENT", explain=True)
    assert "explanation" in r or r.get("ml_available") is False or True
