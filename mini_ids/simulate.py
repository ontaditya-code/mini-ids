"""Safe test traffic for checking the detectors. Only works against private addresses."""

from __future__ import annotations

import ipaddress
import socket
import time
from concurrent.futures import ThreadPoolExecutor


def check_target(target: str) -> str:
    """Returns the target's IP address, or raises if it is not on a private network."""
    address = ipaddress.ip_address(socket.gethostbyname(target))
    if not (address.is_private or address.is_loopback):
        raise ValueError(f"{address} is a public address. The simulator only works on private networks you own.")
    return str(address)


def connect(target: str, port: int, timeout: float = 0.2) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        return sock.connect_ex((target, port)) == 0


def simulate(mode: str, target: str, port: int = 65000) -> int:
    """Runs one kind of test and returns how many connections were tried."""
    target = check_target(target)
    if mode == "scan":
        ports = list(range(1, 101))
    elif mode == "burst":
        ports = [port] * 300
    elif mode == "failed":
        ports = [port] * 40
    else:
        raise ValueError(f"Unknown mode: {mode}")
    started = time.time()
    with ThreadPoolExecutor(max_workers=20) as pool:
        opened = sum(pool.map(lambda p: connect(target, p), ports))
    print(f"{mode}: {len(ports)} connections to {target}, {opened} accepted, {time.time() - started:.1f}s")
    return len(ports)
