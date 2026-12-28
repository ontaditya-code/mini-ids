"""The detection rules.

The engine never captures packets, reads the clock or writes files. Time comes from the packets
themselves, so live traffic, a saved .pcap and a unit test all behave in exactly the same way.
"""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Hashable

from mini_ids.models import Alert, ArpEvent, PacketEvent


@dataclass
class Config:
    window_seconds: float = 10
    port_scan_ports: int = 20
    slow_scan_ports: int = 40
    slow_scan_window: float = 600
    host_sweep_hosts: int = 20
    connection_burst: int = 100
    icmp_flood: int = 200
    failed_connections: int = 15
    brute_force_attempts: int = 12
    brute_force_window: float = 60
    syn_timeout: float = 5
    cooldown_seconds: float = 60
    common_ports: set[int] = field(default_factory=lambda: {22, 53, 80, 123, 443, 853, 5228, 8080, 8443})
    login_ports: set[int] = field(default_factory=lambda: {21, 22, 23, 445, 3389, 5900})
    blocked_ips: set[str] = field(default_factory=set)


class SlidingWindow:
    """Remembers the values seen for each key during the last `seconds`."""

    def __init__(self, seconds: float):
        self.seconds = seconds
        self.items: dict[Hashable, deque] = defaultdict(deque)

    def add(self, key: Hashable, ts: float, value: Hashable = None) -> deque:
        items = self.items[key]
        items.append((ts, value))
        self._trim(items, ts)
        return items

    def count(self, key: Hashable, ts: float) -> int:
        return len(self.add(key, ts))

    def distinct(self, key: Hashable, ts: float, value: Hashable) -> int:
        return len({v for _, v in self.add(key, ts, value)})

    def _trim(self, items: deque, now: float) -> None:
        while items and now - items[0][0] > self.seconds:
            items.popleft()

    def forget_idle(self, now: float) -> None:
        """Drops keys with nothing recent, so memory stays bounded during long runs."""
        for key in list(self.items):
            self._trim(self.items[key], now)
            if not self.items[key]:
                del self.items[key]


class DetectionEngine:
    def __init__(self, config: Config | None = None):
        self.config = c = config or Config()
        self.ports_tried = SlidingWindow(c.window_seconds)
        self.ports_seen: dict[tuple, dict[int, float]] = {}  # last time each port was tried, for slow scans
        self.hosts_tried = SlidingWindow(c.window_seconds)
        self.connections = SlidingWindow(c.window_seconds)
        self.pings = SlidingWindow(c.window_seconds)
        self.failures = SlidingWindow(c.window_seconds)
        self.logins = SlidingWindow(c.brute_force_window)
        self.pending: dict[tuple, float] = {}  # handshakes still waiting for an answer
        self.arp_table: dict[str, str] = {}
        self.last_alert: dict[tuple, float] = {}

    # ---------- input ----------
    def process(self, event: PacketEvent | ArpEvent) -> list[Alert]:
        if isinstance(event, ArpEvent):
            return self._arp(event)
        found = self._blocked(event)
        if event.opens_connection:
            found += self._new_connection(event)
        elif event.accepts_connection:
            found += self._accepted(event)
        elif event.resets_connection:
            found += self._refused(event)
        elif event.echo_request:
            found += self._ping(event)
        return found

    def tick(self, now: float) -> list[Alert]:
        """Call about once a second: expires unanswered handshakes and frees old state."""
        found: list[Alert] = []
        for key, started in list(self.pending.items()):
            if now - started > self.config.syn_timeout:
                del self.pending[key]
                src, _, dst, port = key
                found += self._failed(now, src, dst, port)
        for window in (self.ports_tried, self.hosts_tried, self.connections, self.pings, self.failures, self.logins):
            window.forget_idle(now)
        for pair in list(self.ports_seen):
            self._forget_old_ports(pair, now)
        self.last_alert = {k: t for k, t in self.last_alert.items() if now - t < self.config.cooldown_seconds}
        return found

    # ---------- rules ----------
    def _blocked(self, e: PacketEvent) -> list[Alert]:
        for ip in (e.src_ip, e.dst_ip):
            if ip in self.config.blocked_ips:
                return self._alert(e.ts, "HIGH", "Blocked_IP", e.src_ip, e.dst_ip, -1, e.protocol,
                                   f"{ip} is on the block list")
        return []

    def _new_connection(self, e: PacketEvent) -> list[Alert]:
        c = self.config
        key = (e.src_ip, e.src_port, e.dst_ip, e.dst_port)
        if key in self.pending:
            return []  # a retransmitted SYN is the same attempt, not a new one
        self.pending[key] = e.ts

        found: list[Alert] = []
        ports = self.ports_tried.distinct((e.src_ip, e.dst_ip), e.ts, e.dst_port)
        if ports >= c.port_scan_ports:
            found += self._alert(e.ts, "HIGH", "Port_Scan", e.src_ip, e.dst_ip, -1, "TCP",
                                 f"tried {ports} different ports in {c.window_seconds:g}s")
        else:
            found += self._slow_scan(e)

        attempts = self.connections.count((e.src_ip, e.dst_ip, e.dst_port), e.ts)
        if attempts >= c.connection_burst:
            found += self._alert(e.ts, "HIGH", "Connection_Burst", e.src_ip, e.dst_ip, e.dst_port, "TCP",
                                 f"{attempts} new connections in {c.window_seconds:g}s")

        if e.dst_port not in c.common_ports:
            # Only for unusual ports: a browser opens port 443 on dozens of hosts all day.
            hosts = self.hosts_tried.distinct((e.src_ip, e.dst_port), e.ts, e.dst_ip)
            if hosts >= c.host_sweep_hosts:
                found += self._alert(e.ts, "HIGH", "Host_Sweep", e.src_ip, "multiple", e.dst_port, "TCP",
                                     f"tried the same port on {hosts} hosts in {c.window_seconds:g}s")
        return found

    def _slow_scan(self, e: PacketEvent) -> list[Alert]:
        c, pair = self.config, (e.src_ip, e.dst_ip)
        self.ports_seen.setdefault(pair, {})[e.dst_port] = e.ts
        if len(self.ports_seen[pair]) < c.slow_scan_ports:
            return []
        self._forget_old_ports(pair, e.ts)
        ports = len(self.ports_seen.get(pair, ()))
        if ports < c.slow_scan_ports or ("Port_Scan", *pair, -1) in self.last_alert:
            return []  # too few, or already reported as a fast scan
        return self._alert(e.ts, "MEDIUM", "Slow_Port_Scan", *pair, -1, "TCP",
                           f"tried {ports} different ports in {c.slow_scan_window / 60:g} minutes")

    def _forget_old_ports(self, pair: tuple, now: float) -> None:
        recent = {p: t for p, t in self.ports_seen[pair].items() if now - t <= self.config.slow_scan_window}
        if recent:
            self.ports_seen[pair] = recent
        else:
            del self.ports_seen[pair]

    def _accepted(self, e: PacketEvent) -> list[Alert]:
        # This packet is the server's answer, so the client is the destination.
        client, server, port = e.dst_ip, e.src_ip, e.src_port
        if self.pending.pop((client, e.dst_port, server, port), None) is None:
            return []
        found: list[Alert] = []
        if port in self.config.login_ports:
            count = self.logins.count((client, server, port), e.ts)
            if count >= self.config.brute_force_attempts:
                found += self._alert(e.ts, "HIGH", "Possible_Brute_Force", client, server, port, "TCP",
                                     f"{count} logins opened in {self.config.brute_force_window:g}s")
        if port not in self.config.common_ports:
            found += self._alert(e.ts, "LOW", "Uncommon_Port", client, server, port, "TCP",
                                 f"connected to port {port}, which is not on the common list")
        return found

    def _refused(self, e: PacketEvent) -> list[Alert]:
        # A reset only means "refused" while the handshake is unfinished. Later it is a normal close.
        client, server, port = e.dst_ip, e.src_ip, e.src_port
        if self.pending.pop((client, e.dst_port, server, port), None) is None:
            return []
        return self._failed(e.ts, client, server, port)

    def _failed(self, ts: float, client: str, server: str, port: int) -> list[Alert]:
        count = self.failures.count((client, server, port), ts)
        if count < self.config.failed_connections:
            return []
        return self._alert(ts, "MEDIUM", "Repeated_Failed_Connections", client, server, port, "TCP",
                           f"{count} refused or unanswered connections in {self.config.window_seconds:g}s")

    def _ping(self, e: PacketEvent) -> list[Alert]:
        count = self.pings.count((e.src_ip, e.dst_ip), e.ts)
        if count < self.config.icmp_flood:
            return []
        return self._alert(e.ts, "MEDIUM", "ICMP_Flood", e.src_ip, e.dst_ip, -1, "ICMP",
                           f"{count} pings in {self.config.window_seconds:g}s")

    def _arp(self, e: ArpEvent) -> list[Alert]:
        known = self.arp_table.get(e.ip)
        self.arp_table[e.ip] = e.mac
        if known is None or known == e.mac:
            return []
        return self._alert(e.ts, "HIGH", "ARP_Change", e.ip, "local network", -1, "ARP",
                           f"{e.ip} moved from {known} to {e.mac}; possible ARP spoofing")

    def _alert(self, ts, severity, rule, src, dst, port, protocol, details) -> list[Alert]:
        key = (rule, src, dst, port)
        previous = self.last_alert.get(key)
        if previous is not None and ts - previous < self.config.cooldown_seconds:
            return []
        self.last_alert[key] = ts
        return [Alert(ts, severity, rule, src, dst, port, protocol, details)]
