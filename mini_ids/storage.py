"""Writes alerts and bandwidth readings to disk."""

from __future__ import annotations

import csv
import json
from datetime import datetime, timezone
from pathlib import Path

from mini_ids.models import Alert

METRIC_FIELDS = ["timestamp", "upload_bytes", "download_bytes", "upload_score", "download_score", "anomaly"]


class LogStore:
    def __init__(self, folder: Path, max_bytes: int = 5_000_000):
        self.folder = folder
        self.alerts_path = folder / "alerts.jsonl"
        self.metrics_path = folder / "metrics.csv"
        self.max_bytes = max_bytes
        folder.mkdir(parents=True, exist_ok=True)

    def _rotate(self, path: Path) -> None:
        """Keeps one older file, so a long run cannot fill the disk."""
        if path.exists() and path.stat().st_size >= self.max_bytes:
            path.replace(path.with_name(path.name + ".1"))

    def save_alert(self, alert: Alert) -> None:
        self._rotate(self.alerts_path)
        with self.alerts_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(alert.to_record()) + "\n")

    def save_metrics(self, ts: float, up: int, down: int, up_score: float, down_score: float, anomaly: bool) -> None:
        self._rotate(self.metrics_path)
        is_new = not self.metrics_path.exists()
        with self.metrics_path.open("a", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            if is_new:
                writer.writerow(METRIC_FIELDS)
            stamp = datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="seconds")
            writer.writerow([stamp, up, down, f"{up_score:.2f}", f"{down_score:.2f}", int(anomaly)])


def load_alerts(path: Path, limit: int | None = None) -> list[dict]:
    """Reads alert records, skipping any line cut off by a crash."""
    if not path.exists():
        return []
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    records = []
    for line in lines[-limit:] if limit else lines:
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(record, dict):
            records.append(record)
    return records
