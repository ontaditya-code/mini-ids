"""Writes made-up logs for the README picture: python -m benchmarks.demo_logs demo-logs"""

from __future__ import annotations

import random
import sys
import time
from pathlib import Path

from benchmarks.evaluate import run_v2
from benchmarks.traffic import ATTACKS, make
from mini_ids.baseline import BandwidthBaseline
from mini_ids.storage import LogStore


def main() -> None:
    folder = Path(sys.argv[1] if len(sys.argv) > 1 else "demo-logs")
    if folder.exists():
        raise SystemExit(f"{folder} already exists. Choose a new folder.")
    store, rng = LogStore(folder), random.Random(4)
    up, down = BandwidthBaseline(), BandwidthBaseline()
    start = time.time() - 180
    for i in range(180):
        sent, received = int(rng.gauss(90_000, 20_000)), int(rng.gauss(450_000, 90_000))
        if 120 <= i < 135:
            sent = int(rng.gauss(6_000_000, 400_000))
        up_score, up_alert = up.update(max(0, sent))
        down_score, down_alert = down.update(max(0, received))
        store.save_metrics(start + i, max(0, sent), max(0, received), up_score, down_score, up_alert or down_alert)
    for scenario in ATTACKS:
        for alert in run_v2(make(scenario)):
            store.save_alert(alert)


if __name__ == "__main__":
    main()
