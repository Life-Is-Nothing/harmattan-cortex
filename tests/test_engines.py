"""Unit tests for Cortex engines."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from engines import phishing, nids, log_anomaly, malware, soc_assistant


def test_phishing_bad_url():
    r = phishing.predict("http://paypal-secure-login.tk/verify", "URGENT verify now!")
    assert r["score"] >= 25
    assert r["label"] in ("phishing", "suspect")


def test_phishing_legit():
    r = phishing.predict("https://www.wikipedia.org/wiki/Cybersecurity", "Hello")
    assert r["label"] in ("legit", "suspect")


def test_nids_demo():
    for rec in nids.demo_records():
        p = nids.predict_record(rec)
        assert "label" in p


def test_log_anomaly_sample():
    r = log_anomaly.analyze_logs(log_anomaly.SAMPLE_LOG)
    assert r["ok"]
    assert r["alert_count"] >= 1
    assert any(ip["ip"] == "203.0.113.50" for ip in r["ips"])


def test_malware_script():
    r = malware.analyze("powershell -enc AAA; mimikatz sekurlsa", "evil.ps1")
    assert r["score"] >= 30
    assert r["label"] in ("malicious", "suspicious")


def test_soc_brute():
    r = soc_assistant.assist("Failed password for root from 1.2.3.4 brute force")
    assert r["incident_type"] == "brute_force"
    assert "T1110" in r["mitre"]
    assert r["iocs"]["ips"]
