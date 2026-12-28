"""Plain data types shared by every part of the IDS."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone


@dataclass(frozen=True)
class PacketEvent:
    """The few packet fields the detectors need, independent of any capture library."""

    ts: float
    src_ip: str
    dst_ip: str
    protocol: str  # "TCP", "UDP", "ICMP" or "OTHER"
    src_port: int = -1
    dst_port: int = -1
    flags: str = ""  # TCP flags as letters, for example "S", "SA", "R"
    echo_request: bool = False

    @property
    def opens_connection(self) -> bool:
        """True for the first packet of a TCP handshake (SYN without ACK)."""
        return self.protocol == "TCP" and "S" in self.flags and "A" not in self.flags

    @property
    def accepts_connection(self) -> bool:
        return self.protocol == "TCP" and "S" in self.flags and "A" in self.flags

    @property
    def resets_connection(self) -> bool:
        return self.protocol == "TCP" and "R" in self.flags


@dataclass(frozen=True)
class ArpEvent:
    """One device saying "this IP address belongs to this MAC address"."""

    ts: float
    ip: str
    mac: str


@dataclass(frozen=True)
class Alert:
    ts: float
    severity: str  # LOW, MEDIUM or HIGH
    rule: str
    src_ip: str
    dst_ip: str
    dst_port: int
    protocol: str
    details: str

    def to_record(self) -> dict:
        record = asdict(self)
        record["ts"] = datetime.fromtimestamp(self.ts, timezone.utc).isoformat(timespec="seconds")
        return record

    def __str__(self) -> str:
        port = f":{self.dst_port}" if self.dst_port >= 0 else ""
        return f"[{self.severity}] {self.rule} | {self.src_ip} -> {self.dst_ip}{port} ({self.protocol}) | {self.details}"
