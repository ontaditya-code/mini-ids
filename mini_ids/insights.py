"""Summarises saved alerts. This is counting and simple rules, not machine learning."""

from __future__ import annotations

from collections import Counter

WEIGHTS = {"LOW": 1, "MEDIUM": 5, "HIGH": 20}


def summarise(alerts: list[dict], top: int = 5) -> dict:
    risk: Counter = Counter()
    rules_by_source: dict[str, set[str]] = {}
    for a in alerts:
        src = str(a.get("src_ip", "unknown"))
        risk[src] += WEIGHTS.get(str(a.get("severity")), 1)
        rules_by_source.setdefault(src, set()).add(str(a.get("rule", "unknown")))

    rules = Counter(str(a.get("rule", "unknown")) for a in alerts)
    notes = []
    if rules:
        rule, count = rules.most_common(1)[0]
        if len(alerts) >= 20 and count / len(alerts) > 0.6:
            notes.append(f"{rule} is {count / len(alerts):.0%} of all alerts. Check whether its threshold is too low.")
    return {
        "total": len(alerts),
        "by_severity": dict(Counter(str(a.get("severity", "UNKNOWN")) for a in alerts)),
        "by_rule": dict(rules.most_common()),
        "sources_to_check": [
            {"ip": ip, "risk": score, "rules": sorted(rules_by_source[ip])} for ip, score in risk.most_common(top)
        ],
        "notes": notes,
    }
