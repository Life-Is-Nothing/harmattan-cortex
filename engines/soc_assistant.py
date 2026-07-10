"""
SOC assistant — maps observations to MITRE + playbooks (rule engine).
Optional: enrich with local analysis results from other engines.
"""
from __future__ import annotations

import re
from typing import Any

PLAYBOOKS = {
    "brute_force": {
        "title": "Brute-force SSH / auth",
        "mitre": ["T1110", "T1110.001"],
        "severity": "high",
        "steps": [
            "Bloquer l'IP source (firewall / fail2ban)",
            "Vérifier si un compte a réussi à s'authentifier",
            "Forcer rotation des credentials exposés",
            "Activer MFA / clés SSH uniquement",
            "Chercher lateral movement post-auth",
        ],
    },
    "phishing": {
        "title": "Phishing / credential harvest",
        "mitre": ["T1566", "T1566.002", "T1078"],
        "severity": "high",
        "steps": [
            "Ne pas cliquer / isoler le message",
            "Extraire IoCs (URL, domaine, expéditeur)",
            "Bloquer domaine/URL sur proxy & messagerie",
            "Vérifier si des credentials ont été saisis (logs IdP)",
            "Sensibiliser l'utilisateur cible",
        ],
    },
    "malware": {
        "title": "Malware / script suspect",
        "mitre": ["T1204", "T1059", "T1027"],
        "severity": "critical",
        "steps": [
            "Isoler le poste (réseau)",
            "Collecter hash / fichier pour sandbox",
            "Scanner le parc (hash / YARA)",
            "Analyser persistance (runkeys, tasks, services)",
            "Réimager si compromission confirmée",
        ],
    },
    "dos": {
        "title": "Denial of Service / flood",
        "mitre": ["T1498", "T1499"],
        "severity": "high",
        "steps": [
            "Identifier IP/sources volumétriques",
            "Rate-limit / ACL amont",
            "Activer mitigation anti-DDoS si dispo",
            "Vérifier disponibilité services critiques",
        ],
    },
    "scan": {
        "title": "Reconnaissance / port scan",
        "mitre": ["T1046", "T1595"],
        "severity": "medium",
        "steps": [
            "Logger et géolocaliser la source",
            "Vérifier exposition des services scannés",
            "Bloquer si récurrent hors allowlist",
            "Corréler avec tentatives d'exploit",
        ],
    },
    "c2": {
        "title": "Possible C2 / beaconing",
        "mitre": ["T1071", "T1573", "T1105"],
        "severity": "critical",
        "steps": [
            "Bloquer domaines/IPs C2",
            "Identifier process initiateur (EDR)",
            "Dump mémoire / timeline",
            "Chercher outils dual-use (powershell, certutil)",
        ],
    },
    "generic": {
        "title": "Investigation générique",
        "mitre": ["T1078"],
        "severity": "medium",
        "steps": [
            "Collecter artefacts (logs, PCAP, hash)",
            "Timeline des événements",
            "Scope des systèmes touchés",
            "Contenir → éradiquer → récupérer",
            "Documenter les leçons apprises",
        ],
    },
}

KEYWORDS = [
    (r"brute|failed password|invalid user|auth.?fail", "brute_force"),
    (r"phish|credential|login.?page|verify.?account|urgent.*click", "phishing"),
    (r"malware|ransomware|mimikatz|powershell\s+-enc|trojan|virus", "malware"),
    (r"ddos|syn.?flood|neptune|denial.of.service|udp.?flood", "dos"),
    (r"port.?scan|nmap|portsweep|ipsweep|reconnaissance", "scan"),
    (r"c2|beacon|command.and.control|cobalt|meterpreter", "c2"),
]


def classify_incident(text: str) -> str:
    t = (text or "").lower()
    for pat, key in KEYWORDS:
        if re.search(pat, t, re.I):
            return key
    return "generic"


def assist(
    query: str,
    context: dict | None = None,
) -> dict[str, Any]:
    """
    query: free text from analyst
    context: optional results from other engines
    """
    context = context or {}
    kind = classify_incident(query)

    # upgrade from context
    if context.get("phishing_label") in ("phishing", "suspect"):
        kind = "phishing"
    if context.get("malware_label") in ("malicious", "suspicious"):
        kind = "malware"
    if context.get("nids_family") in ("dos", "probe"):
        kind = "dos" if context.get("nids_family") == "dos" else "scan"
    if context.get("log_alert"):
        kind = "brute_force"

    pb = PLAYBOOKS[kind]
    iocs = extract_iocs(query)
    for v in context.values():
        if isinstance(v, str):
            iocs = merge_iocs(iocs, extract_iocs(v))

    return {
        "incident_type": kind,
        "title": pb["title"],
        "severity": pb["severity"],
        "mitre": pb["mitre"],
        "playbook": pb["steps"],
        "iocs": iocs,
        "summary": _summary(kind, query, iocs),
        "next_actions": pb["steps"][:3],
        "references": [
            f"https://attack.mitre.org/techniques/{m.replace('.', '/')}/" for m in pb["mitre"]
        ],
    }


def extract_iocs(text: str) -> dict[str, list[str]]:
    text = text or ""
    ips = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)
    urls = re.findall(r"https?://[^\s<>\"']+", text)
    domains = re.findall(
        r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|ru|cn|tk|xyz|info|fr)\b",
        text,
        re.I,
    )
    emails = re.findall(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+", text)
    hashes = re.findall(r"\b[a-fA-F0-9]{32}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{64}\b", text)
    return {
        "ips": sorted(set(ips))[:20],
        "urls": sorted(set(urls))[:20],
        "domains": sorted(set(domains))[:20],
        "emails": sorted(set(emails))[:20],
        "hashes": sorted(set(hashes))[:20],
    }


def merge_iocs(a: dict, b: dict) -> dict:
    out = {}
    for k in set(a) | set(b):
        out[k] = sorted(set(a.get(k, []) + b.get(k, [])))[:20]
    return out


def _summary(kind: str, query: str, iocs: dict) -> str:
    n_ioc = sum(len(v) for v in iocs.values())
    return (
        f"Incident classé **{kind}**. "
        f"{n_ioc} IoC(s) extraits. "
        f"Suivre le playbook et corréler avec SIEM/EDR. "
        f"Requête: «{(query or '')[:120]}»"
    )
