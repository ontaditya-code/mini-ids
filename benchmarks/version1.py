"""The packet rules from version 1, kept so the two versions can be compared.

Version 1 also polled the operating system for "failed" connections. That needs a live computer,
so it cannot be replayed here and is left out.
"""

from __future__ import annotations

from collections import defaultdict, deque

from mini_ids.models import ArpEvent

ALLOWED_PORTS = {22, 53, 80, 123, 443}


class Version1:
    def __init__(self):
        self.packets = defaultdict(deque)
        self.ports = defaultdict(deque)
        self.last = {}

    def process(self, e) -> list[tuple[str, str]]:
        """Returns (rule, source address) for each alert."""
        if isinstance(e, ArpEvent):
            return []
        found = []
        times = self.packets[e.src_ip]
        times.append(e.ts)
        while e.ts - times[0] > 10:
            times.popleft()
        if len(times) >= 50:
            found.append("High_Packet_Rate")
        if e.dst_port > 0:
            if e.dst_port not in ALLOWED_PORTS:
                found.append("Uncommon_Destination_Port")
            tried = self.ports[e.src_ip]
            tried.append((e.ts, e.dst_port))
            while e.ts - tried[0][0] > 10:
                tried.popleft()
            if len({p for _, p in tried}) >= 20:
                found.append("Possible_Port_Scan")
        alerts = []
        for rule in found:
            key = (rule, e.src_ip, e.dst_ip, e.dst_port)
            if e.ts - self.last.get(key, -99) >= 10:
                self.last[key] = e.ts
                alerts.append((rule, e.src_ip))
        return alerts
