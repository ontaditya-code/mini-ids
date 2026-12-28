"""Live monitoring: captures packets, runs the engine and tracks bandwidth."""

from __future__ import annotations

import queue
import time

import psutil
from scapy.all import AsyncSniffer  # type: ignore

from mini_ids.baseline import BandwidthBaseline
from mini_ids.capture import to_event
from mini_ids.engine import DetectionEngine
from mini_ids.models import Alert
from mini_ids.storage import LogStore


class Monitor:
    def __init__(self, engine: DetectionEngine, store: LogStore, iface: str | None = None):
        self.engine = engine
        self.store = store
        # Bounded, so a flood cannot use up all memory. Dropped packets are counted and reported.
        self.events: queue.Queue = queue.Queue(maxsize=50_000)
        self.dropped = 0
        self.upload = BandwidthBaseline()
        self.download = BandwidthBaseline()
        self.sniffer = AsyncSniffer(prn=self._receive, store=False, iface=iface)

    def _receive(self, packet) -> None:
        event = to_event(packet)
        if event is None:
            return
        try:
            self.events.put_nowait(event)
        except queue.Full:
            self.dropped += 1

    def report(self, alerts: list[Alert]) -> None:
        for alert in alerts:
            print(alert, flush=True)
            self.store.save_alert(alert)

    def run(self) -> None:
        # Capture runs in its own thread the whole time, so no packets are missed between checks.
        self.sniffer.start()
        print("Mini IDS is running. Press Ctrl+C to stop.")
        previous = psutil.net_io_counters()
        next_tick = time.time() + 1
        try:
            while True:
                try:
                    self.report(self.engine.process(self.events.get(timeout=max(0.01, next_tick - time.time()))))
                except queue.Empty:
                    pass
                if time.time() < next_tick:
                    continue
                if not self.sniffer.running:
                    raise RuntimeError(
                        "Packet capture stopped. Run as Administrator/root, and on Windows install Npcap."
                    )
                now = time.time()
                next_tick = now + 1
                self.report(self.engine.tick(now))
                current = psutil.net_io_counters()
                self._bandwidth(now, current.bytes_sent - previous.bytes_sent, current.bytes_recv - previous.bytes_recv)
                previous = current
        except KeyboardInterrupt:
            print("Mini IDS stopped.")
        finally:
            if self.sniffer.running:
                self.sniffer.stop()
            if self.dropped:
                print(f"Warning: {self.dropped} packets were dropped because traffic was too heavy.")

    def _bandwidth(self, now: float, up: int, down: int) -> None:
        up, down = max(0, up), max(0, down)
        up_score, up_alert = self.upload.update(up)
        down_score, down_alert = self.download.update(down)
        self.store.save_metrics(now, up, down, up_score, down_score, up_alert or down_alert)
        for name, value, score, unusual in (("Upload", up, up_score, up_alert), ("Download", down, down_score, down_alert)):
            if unusual:
                self.report([Alert(now, "LOW", f"Unusual_{name}", "this computer", "network", -1, "ANY",
                                   f"{value / 1e6:.1f} MB/s, far above the recent normal (score {score:.1f})")])
