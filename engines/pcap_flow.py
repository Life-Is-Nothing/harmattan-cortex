"""
Aggregate PCAP / packet list → NIDS-like records + simple scoring.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Any

from engines import nids


def packets_to_flows(packets: list[dict]) -> list[dict]:
    """
    packets: {src,dst,sport,dport,protocol/proto,length,flags?}
    → flow records suitable for nids.predict_record heuristics
    """
    buckets: dict[tuple, dict] = {}
    for p in packets:
        src = p.get("src") or ""
        dst = p.get("dst") or ""
        sport = int(p.get("sport") or 0)
        dport = int(p.get("dport") or 0)
        proto = (p.get("protocol") or p.get("proto") or "TCP").upper()
        if proto in ("HTTP", "TLS", "SSH", "SMB", "RDP", "FTP", "SMTP"):
            l4 = "TCP"
        elif proto in ("DNS", "DHCP", "NTP", "SNMP"):
            l4 = "UDP"
        elif proto in ("TCP", "UDP", "ICMP"):
            l4 = proto
        else:
            l4 = "TCP"
        # bidirectional key
        a = (src, sport, dst, dport, l4)
        b = (dst, dport, src, sport, l4)
        key = a if a <= b else b
        if key not in buckets:
            buckets[key] = {
                "src": src,
                "dst": dst,
                "sport": sport,
                "dport": dport,
                "protocol_type": l4.lower(),
                "service": _guess_service(dport, proto),
                "flag": "SF",
                "count": 0,
                "srv_count": 0,
                "src_bytes": 0,
                "dst_bytes": 0,
                "serror_rate": 0.0,
                "logged_in": 0,
                "duration": 0,
                "same_srv_rate": 1.0,
                "dst_host_count": 1,
                "dst_host_srv_count": 1,
                "dst_host_same_srv_rate": 1.0,
                "dst_host_serror_rate": 0.0,
                "syn": 0,
                "packets": 0,
            }
        fl = buckets[key]
        fl["packets"] += 1
        fl["count"] += 1
        fl["srv_count"] += 1
        length = int(p.get("length") or 0)
        if p.get("src") == fl["src"]:
            fl["src_bytes"] += length
        else:
            fl["dst_bytes"] += length
        flags = str(p.get("flags") or "")
        if "S" in flags and "A" not in flags:
            fl["syn"] += 1
            fl["flag"] = "S0"
        if fl["syn"] and fl["packets"] > 3:
            fl["serror_rate"] = min(1.0, fl["syn"] / fl["packets"])
            fl["dst_host_serror_rate"] = fl["serror_rate"]
    return list(buckets.values())


def _guess_service(port: int, proto: str) -> str:
    m = {
        80: "http",
        443: "http",
        22: "ssh",
        21: "ftp",
        25: "smtp",
        53: "domain_u",
        23: "telnet",
        3389: "other",
    }
    return m.get(port, "private" if port else "other")


def analyze_packets(packets: list[dict]) -> dict[str, Any]:
    flows = packets_to_flows(packets)
    results = []
    attacks = 0
    for fl in flows:
        pred = nids.predict_record(fl)
        pred["flow"] = {
            "src": fl.get("src"),
            "dst": fl.get("dst"),
            "dport": fl.get("dport"),
            "proto": fl.get("protocol_type"),
            "packets": fl.get("packets"),
        }
        if pred.get("label") == "attack":
            attacks += 1
        results.append(pred)
    results.sort(key=lambda x: -float(x.get("score") or 0))
    return {
        "ok": True,
        "flow_count": len(flows),
        "attacks": attacks,
        "normals": len(flows) - attacks,
        "results": results[:100],
        "method": "pcap_flow_to_nids",
    }
