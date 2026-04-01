#!/usr/bin/env python3
"""Lightweight AI-assisted insights from IDS structured logs."""

from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Dict, List


def load_alerts(path: Path) -> List[dict]:
    if not path.exists():
        return []
    alerts: List[dict] = []
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            alerts.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return alerts


def build_insights(alerts: List[dict]) -> Dict[str, object]:
    by_src = Counter()
    by_rule = Counter()
    by_port = Counter()
    severity = Counter()
    src_rules = defaultdict(Counter)

    for a in alerts:
        src = str(a.get("src_ip", "unknown"))
        rule = str(a.get("rule", "unknown"))
        sev = str(a.get("severity", "UNKNOWN"))
        port = int(a.get("dst_port", -1))

        by_src[src] += 1
        by_rule[rule] += 1
        severity[sev] += 1
        src_rules[src][rule] += 1
        if port > 0:
            by_port[port] += 1

    recommended_blacklist = [ip for ip, count in by_src.items() if count >= 20]
    recommended_ports = [port for port, count in by_port.items() if count >= 10]

    patterns = []
    for src, rules in src_rules.items():
        if rules.get("Possible_Port_Scan", 0) >= 2:
            patterns.append(f"{src} shows repeated port-scan behavior")
        if rules.get("High_Packet_Rate", 0) >= 5:
            patterns.append(f"{src} shows repeated traffic burst behavior")

    return {
        "total_alerts": len(alerts),
        "severity_breakdown": dict(severity),
        "top_sources": by_src.most_common(10),
        "top_rules": by_rule.most_common(10),
        "top_ports": by_port.most_common(10),
        "patterns": patterns,
        "recommendations": {
            "candidate_blacklist_ips": recommended_blacklist,
            "candidate_allowed_ports_review": recommended_ports,
            "threshold_hint": (
                "If High_Packet_Rate dominates alerts, increase --pps-threshold by 15-30% "
                "or expand --window-seconds."
            ),
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate AI-assisted IDS insights from JSONL logs")
    parser.add_argument("--alerts-jsonl", default="logs/alerts.jsonl")
    parser.add_argument("--out", default="logs/insights.json")
    args = parser.parse_args()

    alerts = load_alerts(Path(args.alerts_jsonl))
    insights = build_insights(alerts)
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(insights, indent=2), encoding="utf-8")
    print(json.dumps(insights, indent=2))


if __name__ == "__main__":
    main()
