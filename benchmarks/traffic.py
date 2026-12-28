"""Synthetic, labelled traffic. Every address is from a private or documentation range."""

from __future__ import annotations

import random

from mini_ids.models import ArpEvent, PacketEvent

PC, ATTACKER, SERVER = "192.168.1.10", "192.168.1.66", "192.168.1.20"


def tcp(ts, src, dst, sport, dport, flags):
    return PacketEvent(ts, src, dst, "TCP", sport, dport, flags)


def session(ts, client, server, sport, dport, packets=10):
    """A normal connection: handshake, data both ways, then a close that ends in a reset."""
    out = [tcp(ts, client, server, sport, dport, "S"), tcp(ts + 0.02, server, client, dport, sport, "SA"),
           tcp(ts + 0.03, client, server, sport, dport, "A")]
    for i in range(packets):
        out.append(tcp(ts + 0.04 + i * 0.01, server, client, dport, sport, "PA"))
    return out + [tcp(ts + 0.2 + packets * 0.01, server, client, dport, sport, "RA")]


def refused(ts, client, server, sport, dport):
    return [tcp(ts, client, server, sport, dport, "S"), tcp(ts + 0.01, server, client, dport, sport, "RA")]


# ---------- normal traffic ----------
def web_browsing(rng):
    return [e for i in range(150)
            for e in session(i * 0.4, PC, f"203.0.113.{rng.randint(1, 60)}", 50000 + i, 443, rng.randint(5, 60))]


def one_busy_site(rng):
    return [e for i in range(40) for e in session(i * 0.2, PC, "203.0.113.5", 51000 + i, 443, 20)]


def large_download(rng):
    first = session(0, PC, "198.51.100.7", 52000, 443, 0)[:3]
    return first + [tcp(0.1 + i * 0.002, "198.51.100.7", PC, 443, 52000, "A") for i in range(10_000)]


def video_call(rng):
    return [PacketEvent(i * 0.01, *(("198.51.100.9", PC, "UDP", 3478, 53000) if i % 2 else
                                    (PC, "198.51.100.9", "UDP", 53000, 3478))) for i in range(6_000)]


def ssh_work(rng):
    return [e for i in range(3) for e in session(i * 15, PC, SERVER, 54000 + i, 22, 200)]


def printer_is_off(rng):
    return [e for i in range(5) for e in refused(i * 2, PC, "192.168.1.30", 55000 + i, 9100)]


# ---------- attacks ----------
def port_scan(rng):
    return [e for i, p in enumerate(rng.sample(range(1, 1024), 200)) for e in refused(i * 0.03, ATTACKER, SERVER, 40000 + i, p)]


def slow_scan(rng):
    return [e for i, p in enumerate(rng.sample(range(1, 1024), 60)) for e in refused(i * 4, ATTACKER, SERVER, 41000 + i, p)]


def very_slow_scan(rng):
    return [e for i, p in enumerate(rng.sample(range(1, 1024), 60)) for e in refused(i * 30, ATTACKER, SERVER, 45000 + i, p)]


def connection_burst(rng):
    return [tcp(i * 0.01, ATTACKER, SERVER, 1024 + i, 443, "S") for i in range(800)]


def ssh_brute_force(rng):
    return [e for i in range(40) for e in session(i * 1.5, ATTACKER, SERVER, 42000 + i, 22, 4)]


def host_sweep(rng):
    return [tcp(i * 0.05, ATTACKER, f"192.168.1.{i + 100}", 43000 + i, 445, "S") for i in range(60)]


def ping_flood(rng):
    return [PacketEvent(i * 0.01, ATTACKER, SERVER, "ICMP", echo_request=True) for i in range(1_000)]


def failed_beacon(rng):
    return [e for i in range(40) for e in refused(i * 0.4, ATTACKER, "203.0.113.99", 44000 + i, 4444)]


def arp_spoofing(rng):
    return [ArpEvent(0, "192.168.1.1", "02:00:00:00:00:01"), ArpEvent(5, "192.168.1.1", "02:00:00:00:00:66")]


NORMAL = [web_browsing, one_busy_site, large_download, video_call, ssh_work, printer_is_off]
# Each attack is paired with the rule that should name it.
ATTACKS = {port_scan: "Port_Scan", slow_scan: "Slow_Port_Scan", very_slow_scan: "Slow_Port_Scan",
           connection_burst: "Connection_Burst",
           ssh_brute_force: "Possible_Brute_Force", host_sweep: "Host_Sweep", ping_flood: "ICMP_Flood",
           failed_beacon: "Repeated_Failed_Connections", arp_spoofing: "ARP_Change"}


def make(scenario, seed: int = 1) -> list:
    return sorted(scenario(random.Random(seed)), key=lambda e: e.ts)
