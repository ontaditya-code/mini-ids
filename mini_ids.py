#!/usr/bin/env python3
"""Mini IDS: adaptive intrusion detection with structured intelligence logs."""

from __future__ import annotations

import argparse
import csv
import json
import logging
import time
from collections import defaultdict, deque
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from statistics import mean, pstdev
from typing import Deque, Dict, List, Optional, Set, Tuple

import psutil
from scapy.all import IP, TCP, UDP, sniff  # type: ignore


@dataclass
class Alert:
    ts: str
    severity: str
    rule: str
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    details: str


class MiniIDS:
    def __init__(
        self,
        log_file: Path,
        alert_jsonl: Path,
        baseline_window: int,
        baseline_zscore: float,
        pps_threshold: int,
        portscan_threshold: int,
        window_seconds: int,
        allowed_ports: Set[int],
        blacklist_ips: Set[str],
        whitelist_ips: Set[str],
        snapshot_csv: Path,
        metrics_csv: Path,
        alert_cooldown_seconds: int,
        iface: Optional[str] = None,
    ) -> None:
        self.log_file = log_file
        self.alert_jsonl = alert_jsonl
        self.baseline_window = baseline_window
        self.baseline_zscore = baseline_zscore
        self.pps_threshold = pps_threshold
        self.portscan_threshold = portscan_threshold
        self.window_seconds = window_seconds
        self.allowed_ports = allowed_ports
        self.blacklist_ips = blacklist_ips
        self.whitelist_ips = whitelist_ips
        self.snapshot_csv = snapshot_csv
        self.metrics_csv = metrics_csv
        self.alert_cooldown_seconds = alert_cooldown_seconds
        self.iface = iface

        self.packet_times: Dict[str, Deque[float]] = defaultdict(deque)
        self.port_scan_windows: Dict[str, Deque[Tuple[float, int]]] = defaultdict(deque)
        self.failed_conn_times: Dict[str, Deque[float]] = defaultdict(deque)

        self.sent_rates: Deque[int] = deque(maxlen=baseline_window)
        self.recv_rates: Deque[int] = deque(maxlen=baseline_window)
        self.last_net_bytes: Optional[Tuple[int, int]] = None

        # Prevent noisy duplicate alerts for the same signal.
        self.last_alert_at: Dict[Tuple[str, str, str, int], float] = {}

    def setup_storage(self) -> None:
        self.log_file.parent.mkdir(parents=True, exist_ok=True)
        self.alert_jsonl.parent.mkdir(parents=True, exist_ok=True)
        self.metrics_csv.parent.mkdir(parents=True, exist_ok=True)
        self.snapshot_csv.parent.mkdir(parents=True, exist_ok=True)

        logging.basicConfig(
            filename=self.log_file,
            level=logging.INFO,
            format="%(asctime)s | %(levelname)s | %(message)s",
        )
        logging.info("Mini IDS started")

        if not self.metrics_csv.exists():
            with self.metrics_csv.open("w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow(
                    [
                        "timestamp",
                        "upload_bps",
                        "download_bps",
                        "upload_zscore",
                        "download_zscore",
                        "upload_anomaly",
                        "download_anomaly",
                    ]
                )

        if not self.alert_jsonl.exists():
            self.alert_jsonl.touch()

    def _utc_now(self) -> str:
        return datetime.utcnow().isoformat(timespec="seconds") + "Z"

    def _within_window(self, dq: Deque[float], now: float) -> None:
        while dq and now - dq[0] > self.window_seconds:
            dq.popleft()

    def _zscore(self, value: int, history: List[int]) -> float:
        if len(history) < max(10, self.baseline_window // 4):
            return 0.0
        mu = mean(history)
        sigma = pstdev(history)
        if sigma <= 1:
            return 0.0
        return (value - mu) / sigma

    def _emit_alert(self, alert: Alert) -> None:
        key = (alert.rule, alert.src_ip, alert.dst_ip, alert.dst_port)
        now = time.time()
        previous = self.last_alert_at.get(key)
        if previous is not None and now - previous < self.alert_cooldown_seconds:
            return
        self.last_alert_at[key] = now

        record = asdict(alert)
        line = (
            f"[{alert.severity}] {alert.rule} | {alert.src_ip}:{alert.src_port} -> "
            f"{alert.dst_ip}:{alert.dst_port} ({alert.protocol}) | {alert.details}"
        )
        print(line, flush=True)
        logging.warning(line)
        with self.alert_jsonl.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, separators=(",", ":")) + "\n")

    def _update_packet_rate(self, src_ip: str, now: float) -> int:
        dq = self.packet_times[src_ip]
        dq.append(now)
        self._within_window(dq, now)
        return len(dq)

    def _update_scan_ports(self, src_ip: str, dst_port: int, now: float) -> int:
        dq = self.port_scan_windows[src_ip]
        dq.append((now, dst_port))
        while dq and now - dq[0][0] > self.window_seconds:
            dq.popleft()
        return len({p for _, p in dq})

    def _update_failed_connections(self) -> None:
        now = time.time()
        for conn in psutil.net_connections(kind="inet"):
            if not conn.raddr:
                continue
            src_ip = conn.raddr.ip
            if conn.status in {"SYN_SENT", "TIME_WAIT", "CLOSE_WAIT"}:
                dq = self.failed_conn_times[src_ip]
                dq.append(now)
                self._within_window(dq, now)
                if len(dq) >= 15:
                    self._emit_alert(
                        Alert(
                            ts=self._utc_now(),
                            severity="MEDIUM",
                            rule="Repeated_Failed_Connections",
                            src_ip=src_ip,
                            dst_ip="local_host",
                            src_port=conn.raddr.port,
                            dst_port=conn.laddr.port if conn.laddr else -1,
                            protocol="TCP",
                            details=f"{len(dq)} failed/half-open states in {self.window_seconds}s",
                        )
                    )

    def baseline_check(self) -> None:
        net = psutil.net_io_counters()
        current = (net.bytes_sent, net.bytes_recv)
        if self.last_net_bytes is None:
            self.last_net_bytes = current
            return

        sent_delta = max(0, current[0] - self.last_net_bytes[0])
        recv_delta = max(0, current[1] - self.last_net_bytes[1])

        sent_history = list(self.sent_rates)
        recv_history = list(self.recv_rates)
        sent_z = self._zscore(sent_delta, sent_history)
        recv_z = self._zscore(recv_delta, recv_history)

        upload_anomaly = int(sent_z >= self.baseline_zscore)
        download_anomaly = int(recv_z >= self.baseline_zscore)

        if upload_anomaly:
            self._emit_alert(
                Alert(
                    ts=self._utc_now(),
                    severity="MEDIUM",
                    rule="Behavioral_Upload_Anomaly",
                    src_ip="local_host",
                    dst_ip="multiple",
                    src_port=-1,
                    dst_port=-1,
                    protocol="N/A",
                    details=f"Upload {sent_delta} B/s exceeded baseline (z={sent_z:.2f})",
                )
            )

        if download_anomaly:
            self._emit_alert(
                Alert(
                    ts=self._utc_now(),
                    severity="MEDIUM",
                    rule="Behavioral_Download_Anomaly",
                    src_ip="multiple",
                    dst_ip="local_host",
                    src_port=-1,
                    dst_port=-1,
                    protocol="N/A",
                    details=f"Download {recv_delta} B/s exceeded baseline (z={recv_z:.2f})",
                )
            )

        print(
            f"Traffic | upload={sent_delta}B/s (z={sent_z:.2f}) "
            f"download={recv_delta}B/s (z={recv_z:.2f})",
            flush=True,
        )

        with self.metrics_csv.open("a", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(
                [
                    self._utc_now(),
                    sent_delta,
                    recv_delta,
                    f"{sent_z:.4f}",
                    f"{recv_z:.4f}",
                    upload_anomaly,
                    download_anomaly,
                ]
            )

        self.sent_rates.append(sent_delta)
        self.recv_rates.append(recv_delta)
        self.last_net_bytes = current

    def packet_callback(self, packet) -> None:  # type: ignore[no-untyped-def]
        if IP not in packet:
            return

        now = time.time()
        ip_layer = packet[IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        src_port = -1
        dst_port = -1
        protocol = "IP"

        if TCP in packet:
            protocol = "TCP"
            src_port = int(packet[TCP].sport)
            dst_port = int(packet[TCP].dport)
        elif UDP in packet:
            protocol = "UDP"
            src_port = int(packet[UDP].sport)
            dst_port = int(packet[UDP].dport)

        if src_ip in self.blacklist_ips:
            self._emit_alert(
                Alert(
                    ts=self._utc_now(),
                    severity="HIGH",
                    rule="Blacklisted_Source_IP",
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=src_port,
                    dst_port=dst_port,
                    protocol=protocol,
                    details="Source IP appears in local blacklist",
                )
            )

        if self.whitelist_ips and src_ip not in self.whitelist_ips:
            self._emit_alert(
                Alert(
                    ts=self._utc_now(),
                    severity="LOW",
                    rule="Unknown_Source_IP",
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=src_port,
                    dst_port=dst_port,
                    protocol=protocol,
                    details="Source IP is outside trusted whitelist",
                )
            )

        pps = self._update_packet_rate(src_ip, now)
        if pps >= self.pps_threshold:
            self._emit_alert(
                Alert(
                    ts=self._utc_now(),
                    severity="MEDIUM",
                    rule="High_Packet_Rate",
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=src_port,
                    dst_port=dst_port,
                    protocol=protocol,
                    details=f"{pps} packets in {self.window_seconds}s",
                )
            )

        if dst_port > 0 and dst_port not in self.allowed_ports:
            self._emit_alert(
                Alert(
                    ts=self._utc_now(),
                    severity="LOW",
                    rule="Uncommon_Destination_Port",
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=src_port,
                    dst_port=dst_port,
                    protocol=protocol,
                    details=f"Destination port {dst_port} outside configured baseline",
                )
            )

        if dst_port > 0:
            unique_port_count = self._update_scan_ports(src_ip, dst_port, now)
            if unique_port_count >= self.portscan_threshold:
                self._emit_alert(
                    Alert(
                        ts=self._utc_now(),
                        severity="HIGH",
                        rule="Possible_Port_Scan",
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        src_port=src_port,
                        dst_port=dst_port,
                        protocol=protocol,
                        details=(
                            f"{unique_port_count} unique destination ports "
                            f"from source in {self.window_seconds}s"
                        ),
                    )
                )

    def write_connection_snapshot(self, csv_path: Path) -> None:
        with csv_path.open("w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["local_addr", "remote_addr", "status", "pid"])
            for conn in psutil.net_connections(kind="inet"):
                local = f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else ""
                remote = f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else ""
                writer.writerow([local, remote, conn.status, conn.pid])

    def run(self) -> None:
        self.setup_storage()
        print("Mini IDS running. Press Ctrl+C to stop.")
        print("Tip: run as Administrator/root for full packet visibility.")

        last_snapshot = 0.0
        self.write_connection_snapshot(self.snapshot_csv)

        try:
            while True:
                # timeout keeps loop alive for periodic behavioral checks even in low traffic.
                sniff(prn=self.packet_callback, store=False, iface=self.iface, timeout=1)
                self.baseline_check()
                self._update_failed_connections()

                now = time.time()
                if now - last_snapshot >= 15:
                    self.write_connection_snapshot(self.snapshot_csv)
                    last_snapshot = now
        except KeyboardInterrupt:
            print("Mini IDS stopped.")


def parse_int_set(raw: str) -> Set[int]:
    if not raw.strip():
        return set()
    return {int(x.strip()) for x in raw.split(",") if x.strip()}


def parse_str_set(raw: str) -> Set[str]:
    if not raw.strip():
        return set()
    return {x.strip() for x in raw.split(",") if x.strip()}


def main() -> None:
    parser = argparse.ArgumentParser(description="Adaptive mini IDS with packet and behavior-based detection")
    parser.add_argument("--log-file", default="logs/ids.log", help="Path to human-readable log file")
    parser.add_argument("--alerts-jsonl", default="logs/alerts.jsonl", help="Path to structured JSONL alerts")
    parser.add_argument("--iface", default=None, help="Network interface for sniffing (optional)")
    parser.add_argument("--baseline-window", type=int, default=120, help="Samples kept for behavior baseline")
    parser.add_argument("--baseline-zscore", type=float, default=2.5, help="Z-score threshold for anomalies")
    parser.add_argument("--pps-threshold", type=int, default=50, help="Packets per source per window threshold")
    parser.add_argument("--portscan-threshold", type=int, default=20, help="Unique destination ports per source window")
    parser.add_argument("--window-seconds", type=int, default=10)
    parser.add_argument("--alert-cooldown-seconds", type=int, default=10)
    parser.add_argument("--allowed-ports", default="22,53,80,123,443", help="Comma-separated baseline ports")
    parser.add_argument("--blacklist-ips", default="", help="Comma-separated known bad source IPs")
    parser.add_argument("--whitelist-ips", default="", help="Comma-separated trusted source IPs")
    parser.add_argument(
        "--connections-csv",
        default="logs/connections_snapshot.csv",
        help="Where to write current connection snapshot",
    )
    parser.add_argument(
        "--metrics-csv",
        default="logs/traffic_metrics.csv",
        help="Where to append throughput metrics for dashboarding",
    )

    args = parser.parse_args()
    ids = MiniIDS(
        log_file=Path(args.log_file),
        alert_jsonl=Path(args.alerts_jsonl),
        baseline_window=args.baseline_window,
        baseline_zscore=args.baseline_zscore,
        pps_threshold=args.pps_threshold,
        portscan_threshold=args.portscan_threshold,
        window_seconds=args.window_seconds,
        allowed_ports=parse_int_set(args.allowed_ports),
        blacklist_ips=parse_str_set(args.blacklist_ips),
        whitelist_ips=parse_str_set(args.whitelist_ips),
        snapshot_csv=Path(args.connections_csv),
        metrics_csv=Path(args.metrics_csv),
        alert_cooldown_seconds=args.alert_cooldown_seconds,
        iface=args.iface,
    )
    ids.run()


if __name__ == "__main__":
    main()
