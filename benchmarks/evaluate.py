"""Compares version 1 and version 2 on the same traffic: python -m benchmarks.evaluate"""

from __future__ import annotations

import time

from benchmarks.traffic import ATTACKS, NORMAL, make
from benchmarks.version1 import Version1
from mini_ids.engine import DetectionEngine


def run_v2(events) -> list:
    engine, alerts, now = DetectionEngine(), [], None
    for e in events:
        if now is None or e.ts - now >= 1:
            now = e.ts
            alerts += engine.tick(now)
        alerts += engine.process(e)
    return alerts + engine.tick(now + 6)


def run_v1(events) -> list:
    engine = Version1()
    return [a for e in events for a in engine.process(e)]


def main() -> None:
    print("| Normal traffic | v1 false alerts | v2 false alerts |\n|---|---|---|")
    totals = [0, 0]
    for scenario in NORMAL:
        events = make(scenario)
        old, new = len(run_v1(events)), len(run_v2(events))
        totals[0] += old
        totals[1] += new
        print(f"| {scenario.__name__} | {old} | {new} |")
    print(f"| **Total** | **{totals[0]}** | **{totals[1]}** |")

    print("\n| Attack | v1 alerts | v2 alerts | v2 named it correctly |\n|---|---|---|---|")
    for scenario, rule in ATTACKS.items():
        events = make(scenario)
        old, new = run_v1(events), run_v2(events)
        print(f"| {scenario.__name__} | {len(old)} | {len(new)} | {'yes' if any(a.rule == rule for a in new) else 'NO'} |")

    events = [e for s in [*NORMAL, *ATTACKS] for e in make(s)]
    started = time.perf_counter()
    for scenario in [*NORMAL, *ATTACKS]:
        run_v2(make(scenario))
    print(f"\nSpeed: about {len(events) / (time.perf_counter() - started):,.0f} packets per second")


if __name__ == "__main__":
    main()
