#!/usr/bin/env python3
"""Smart dashboard for Mini IDS metrics and intelligence logs."""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter, deque
from pathlib import Path
from typing import Deque, Dict, List, Tuple

import matplotlib.pyplot as plt
from matplotlib.animation import FuncAnimation


def read_metrics(csv_path: Path, max_points: int = 180) -> Tuple[List[str], List[int], List[int], List[float], List[float], List[int], List[int]]:
    if not csv_path.exists():
        return [], [], [], [], [], [], []

    rows: Deque[Tuple[str, int, int, float, float, int, int]] = deque(maxlen=max_points)
    with csv_path.open("r", newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            try:
                rows.append(
                    (
                        row["timestamp"].replace("T", " ")[11:19],
                        int(row["upload_bps"]),
                        int(row["download_bps"]),
                        float(row.get("upload_zscore", 0.0)),
                        float(row.get("download_zscore", 0.0)),
                        int(row.get("upload_anomaly", 0)),
                        int(row.get("download_anomaly", 0)),
                    )
                )
            except (KeyError, ValueError):
                continue

    if not rows:
        return [], [], [], [], [], [], []

    ts, up, down, uz, dz, ua, da = zip(*rows)
    return list(ts), list(up), list(down), list(uz), list(dz), list(ua), list(da)


def read_alert_intel(jsonl_path: Path, max_records: int = 1500) -> Dict[str, Counter]:
    intel = {
        "severity": Counter(),
        "src_ip": Counter(),
        "dst_port": Counter(),
        "rule": Counter(),
    }
    if not jsonl_path.exists():
        return intel

    lines = jsonl_path.read_text(encoding="utf-8", errors="ignore").splitlines()[-max_records:]
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue

        intel["severity"][str(obj.get("severity", "UNKNOWN"))] += 1
        src_ip = str(obj.get("src_ip", "unknown"))
        intel["src_ip"][src_ip] += 1

        dst_port = int(obj.get("dst_port", -1))
        if dst_port > 0:
            intel["dst_port"][dst_port] += 1

        rule = str(obj.get("rule", "unknown"))
        intel["rule"][rule] += 1

    return intel


def main() -> None:
    parser = argparse.ArgumentParser(description="Live dashboard for Mini IDS")
    parser.add_argument("--metrics-csv", default="logs/traffic_metrics.csv")
    parser.add_argument("--alerts-jsonl", default="logs/alerts.jsonl")
    args = parser.parse_args()

    metrics_path = Path(args.metrics_csv)
    alerts_path = Path(args.alerts_jsonl)

    fig, axes = plt.subplots(2, 2, figsize=(14, 8), constrained_layout=True)
    fig.canvas.manager.set_window_title("Mini IDS Intelligence Dashboard")

    def update(_frame: int) -> None:
        ts, up, down, up_z, down_z, up_anom, down_anom = read_metrics(metrics_path)
        intel = read_alert_intel(alerts_path)

        for ax in axes.flat:
            ax.clear()

        ax1 = axes[0, 0]
        ax2 = axes[0, 1]
        ax3 = axes[1, 0]
        ax4 = axes[1, 1]

        if ts:
            ax1.plot(ts, up, label="Upload B/s", color="#c2410c", linewidth=1.8)
            ax1.plot(ts, down, label="Download B/s", color="#0369a1", linewidth=1.8)
            highlight_x = [t for t, a, b in zip(ts, up_anom, down_anom) if a or b]
            highlight_y = [max(u, d) for u, d, a, b in zip(up, down, up_anom, down_anom) if a or b]
            if highlight_x:
                ax1.scatter(highlight_x, highlight_y, color="#dc2626", s=20, label="Behavioral anomaly")
            ax1.set_xticks(ts[:: max(1, len(ts) // 7)])
            ax1.tick_params(axis="x", rotation=25, labelsize=8)
        ax1.set_title("Throughput + Behavioral Anomalies")
        ax1.set_ylabel("Bytes/s")
        ax1.grid(alpha=0.2)
        ax1.legend(loc="upper left", fontsize=8)

        top_ips = intel["src_ip"].most_common(5)
        if top_ips:
            labels = [ip for ip, _ in top_ips]
            counts = [count for _, count in top_ips]
            ax2.barh(labels[::-1], counts[::-1], color="#b91c1c")
        ax2.set_title("Top Suspicious Source IPs")
        ax2.set_xlabel("Alert count")
        ax2.grid(axis="x", alpha=0.2)

        top_ports = intel["dst_port"].most_common(6)
        if top_ports:
            labels = [str(port) for port, _ in top_ports]
            counts = [count for _, count in top_ports]
            ax3.bar(labels, counts, color="#0f766e")
        ax3.set_title("Most Targeted Destination Ports")
        ax3.set_xlabel("Port")
        ax3.set_ylabel("Hits")
        ax3.grid(axis="y", alpha=0.2)

        top_rules = intel["rule"].most_common(6)
        if top_rules:
            labels = [rule for rule, _ in top_rules]
            counts = [count for _, count in top_rules]
            ax4.barh(labels[::-1], counts[::-1], color="#047857")
        ax4.set_title("Attack Timeline Proxy (Recent Rule Frequency)")
        ax4.set_xlabel("Occurrences")
        ax4.grid(axis="x", alpha=0.2)

    FuncAnimation(fig, update, interval=2000, cache_frame_data=False)
    plt.show()


if __name__ == "__main__":
    main()
