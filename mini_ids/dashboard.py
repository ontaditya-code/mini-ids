"""Charts of recent bandwidth and alerts, live or saved to an image."""

from __future__ import annotations

import csv
from collections import Counter, deque
from datetime import datetime
from pathlib import Path

from mini_ids.storage import load_alerts

UP, DOWN, ALERT, BAR = "#c2410c", "#0369a1", "#dc2626", "#0f766e"


def read_metrics(path: Path, limit: int = 180) -> list[dict]:
    if not path.exists():
        return []
    rows: deque = deque(maxlen=limit)
    with path.open(newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            try:
                rows.append({
                    "time": datetime.fromisoformat(row["timestamp"]).astimezone(),
                    "up": int(row["upload_bytes"]) / 1e6,
                    "down": int(row["download_bytes"]) / 1e6,
                    "anomaly": row["anomaly"] == "1",
                })
            except (KeyError, TypeError, ValueError):
                continue
    return list(rows)


def _bars(ax, title: str, counts: Counter) -> None:
    ax.set_title(title, loc="left")
    if not counts:
        ax.text(0.5, 0.5, "No alerts yet", ha="center", va="center", transform=ax.transAxes, color="#666")
        ax.set_xticks([])
        ax.set_yticks([])
        return
    top = counts.most_common(8)[::-1]
    bars = ax.barh([str(k) for k, _ in top], [n for _, n in top], color=BAR)
    ax.bar_label(bars, padding=3)
    ax.margins(x=0.12)
    ax.set_xlabel("Alerts")
    ax.xaxis.get_major_locator().set_params(integer=True)


def draw(fig, folder: Path) -> None:
    from matplotlib.dates import DateFormatter

    fig.clear()
    grid = fig.add_gridspec(2, 2)
    rows = read_metrics(folder / "metrics.csv")
    alerts = load_alerts(folder / "alerts.jsonl", limit=1500)

    ax = fig.add_subplot(grid[0, :])
    ax.set_title("Bandwidth", loc="left")
    ax.set_ylabel("MB/s")
    if rows:
        times = [r["time"] for r in rows]
        ax.plot(times, [r["down"] for r in rows], color=DOWN, label="Download")
        ax.plot(times, [r["up"] for r in rows], color=UP, label="Upload")
        odd = [r for r in rows if r["anomaly"]]
        if odd:
            ax.scatter([r["time"] for r in odd], [max(r["up"], r["down"]) for r in odd],
                       color=ALERT, zorder=3, label="Unusual")
        ax.xaxis.set_major_formatter(DateFormatter("%H:%M:%S", tz=times[0].tzinfo))
        ax.legend(loc="upper left", frameon=False)
    _bars(fig.add_subplot(grid[1, 0]), "Alerts by rule", Counter(a.get("rule", "unknown") for a in alerts))
    _bars(fig.add_subplot(grid[1, 1]), "Alerts by source", Counter(a.get("src_ip", "unknown") for a in alerts))
    for ax in fig.axes:
        ax.spines[["top", "right"]].set_visible(False)


def show(folder: Path, save: Path | None = None) -> None:
    if save:
        import matplotlib

        matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.animation import FuncAnimation

    fig = plt.figure("Mini IDS", figsize=(12, 7), layout="constrained")
    draw(fig, folder)
    if save:
        fig.savefig(save, dpi=130)
        print(f"Saved {save}")
        return
    # Matplotlib stops an animation that nothing refers to, so this name has to stay.
    animation = FuncAnimation(fig, lambda _: draw(fig, folder), interval=2000, cache_frame_data=False)
    plt.show()
    del animation
