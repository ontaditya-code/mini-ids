"""Turns Scapy packets into the engine's own event types."""

from __future__ import annotations

from pathlib import Path
from typing import Iterator

from scapy.all import ARP, ICMP, IP, TCP, UDP, IPv6, PcapReader  # type: ignore

from mini_ids.models import ArpEvent, PacketEvent


def to_event(packet) -> PacketEvent | ArpEvent | None:
    ts = float(packet.time)
    if ARP in packet:
        arp = packet[ARP]
        # 0.0.0.0 is a device checking whether an address is free, not claiming it.
        return None if arp.psrc == "0.0.0.0" else ArpEvent(ts, arp.psrc, arp.hwsrc)
    if IP in packet:
        ip = packet[IP]
    elif IPv6 in packet:
        ip = packet[IPv6]
    else:
        return None
    if TCP in packet:
        tcp = packet[TCP]
        return PacketEvent(ts, ip.src, ip.dst, "TCP", int(tcp.sport), int(tcp.dport), str(tcp.flags))
    if UDP in packet:
        udp = packet[UDP]
        return PacketEvent(ts, ip.src, ip.dst, "UDP", int(udp.sport), int(udp.dport))
    if ICMP in packet:
        return PacketEvent(ts, ip.src, ip.dst, "ICMP", echo_request=packet[ICMP].type == 8)
    return PacketEvent(ts, ip.src, ip.dst, "OTHER")


def read_pcap(path: Path) -> Iterator[PacketEvent | ArpEvent]:
    with PcapReader(str(path)) as packets:
        for packet in packets:
            event = to_event(packet)
            if event is not None:
                yield event
